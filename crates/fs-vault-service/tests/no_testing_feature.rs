//! The service binary must not be built with the `testing` feature of the vault crates: through it `Spent::for_tests`,
//! `Hardened::for_tests` and `LedgerFlaw` are open to any consumer (advisor 2 K5). Only the dev-dependencies of the tests switch it on.
//!
//! Pattern: Tree row - reads `cargo tree` of the NORMAL edges (no dev-dependencies) with their features.

use std::process::Command;

#[test]
fn the_service_binary_has_no_testing_feature_of_the_vault_crates() {
    let out = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--offline",
            "--locked",
            "-p",
            "fs-vault-service",
            "--edges",
            "normal,build",
            "--prefix",
            "none",
            "--format",
            "{p} [{f}]",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo tree runs");
    assert!(
        out.status.success(),
        "cargo tree: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tree = String::from_utf8(out.stdout).expect("utf-8");
    let vault_lines: Vec<&str> = tree.lines().filter(|l| l.starts_with("fs-vault")).collect();
    assert!(
        vault_lines.iter().any(|l| l.starts_with("fs-vault v")),
        "the tree names the vault crate: {vault_lines:?}"
    );
    for line in vault_lines {
        let features = line.split_once('[').map_or("", |(_, f)| f);
        assert!(
            !features
                .split(',')
                .any(|f| f.trim().trim_end_matches(']') == "testing"),
            "the `testing` feature is on in a normal edge: {line}"
        );
    }
}

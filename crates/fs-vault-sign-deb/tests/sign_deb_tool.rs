//! Pattern: Arrange-Act-Assert (the tool `fs-vault-sign-deb`: a test vault is made on the first use, `InRelease` and `Release.gpg`
//! verify with its public key; an existing output and an empty Release are refused; a missing place is a usage error).

mod support;

use std::path::Path;
use std::process::{Command, Output};

use fs_vault_sign::PUBLIC_KEY_FILE;
use fs_vault_sign_deb::{IN_RELEASE_FILE, RELEASE_GPG_FILE};
use support::{RELEASE, detached_verifies, folder, in_release_verifies, names};

const TOOL: &str = env!("CARGO_BIN_EXE_fs-vault-sign-deb");

fn run(arguments: &[&str], places: &[&Path]) -> Output {
    Command::new(TOOL)
        .args(arguments)
        .args(places)
        .env("FS_TEST_SIGN_PASSPHRASE", "CANARY-deb-tool-passphrase")
        .output()
        .unwrap()
}

#[test]
fn the_tool_signs_a_release_that_verifies_and_refuses_to_overwrite() {
    let work = folder("tool");
    let (vault, release, out) = (work.join("vault"), work.join("Release"), work.join("dist"));
    std::fs::write(&release, RELEASE).unwrap();
    std::fs::create_dir(&out).unwrap();
    let options = ["--passphrase-env", "FS_TEST_SIGN_PASSPHRASE"];
    let first = run(&options, &[&vault, &release, &out]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let line = String::from_utf8(first.stdout).unwrap();
    assert!(
        line.starts_with("signed ")
            && line.contains(" fingerprint ")
            && line.contains(" sha256 ")
            && line.contains(" text-sha256 "),
        "{line}"
    );
    assert!(!line.contains("CANARY") && !String::from_utf8_lossy(&first.stderr).contains("CANARY"));
    let public = std::fs::read_to_string(vault.join(PUBLIC_KEY_FILE)).unwrap();
    assert!(in_release_verifies(
        &std::fs::read(out.join(IN_RELEASE_FILE)).unwrap(),
        &public
    ));
    let detached = std::fs::read(out.join(RELEASE_GPG_FILE)).unwrap();
    assert!(detached_verifies(RELEASE.as_bytes(), &detached, &public));

    let again = run(&options, &[&vault, &release, &out]);
    assert_eq!(again.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&again.stderr).contains("output-exists"));

    let empty = work.join("Empty");
    std::fs::write(&empty, b"").unwrap();
    let other = work.join("other");
    std::fs::create_dir(&other).unwrap();
    let refused = run(&options, &[&vault, &empty, &other]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("not-a-release-file"));
    assert_eq!(names(&other), Vec::<String>::new());

    let usage = run(&options, &[&vault, &release]);
    assert_eq!(usage.status.code(), Some(2));
    let unknown = run(&["--resign"], &[&vault, &release, &other]);
    assert_eq!(
        unknown.status.code(),
        Some(2),
        "an unknown option is a usage error"
    );
    assert_eq!(names(&other), Vec::<String>::new());
}

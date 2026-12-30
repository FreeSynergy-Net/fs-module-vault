//! Pattern: Arrange-Act-Assert (the tool `fs-vault-sign-rpm`: a test vault is made on the first use, the signed package verifies
//! with its public key; an existing output and a signed input are refused; without the four expected fields it is a usage error).

mod support;

use std::path::Path;
use std::process::{Command, Output};

use fs_vault_sign::PUBLIC_KEY_FILE;
use support::{ARCH, NAME, RELEASE, VERSION, folder, small_rpm, verifies};

const TOOL: &str = env!("CARGO_BIN_EXE_fs-vault-sign-rpm");

fn run(arguments: &[&str], places: &[&Path]) -> Output {
    Command::new(TOOL)
        .args(arguments)
        .args(places)
        .env("FS_TEST_SIGN_PASSPHRASE", "CANARY-rpm-tool-passphrase")
        .output()
        .unwrap()
}

#[test]
fn the_tool_signs_a_package_that_verifies_and_refuses_to_overwrite() {
    let work = folder("tool");
    let (vault, input, output) = (
        work.join("vault"),
        work.join("in.rpm"),
        work.join("out.rpm"),
    );
    small_rpm(&input);
    let options = [
        "--passphrase-env",
        "FS_TEST_SIGN_PASSPHRASE",
        "--name",
        NAME,
        "--version",
        VERSION,
        "--release",
        RELEASE,
        "--arch",
        ARCH,
    ];
    let first = run(&options, &[&vault, &input, &output]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let line = String::from_utf8(first.stdout).unwrap();
    assert!(
        line.starts_with("signed ") && line.contains(" fingerprint ") && line.contains(" sha256 "),
        "{line}"
    );
    let public = std::fs::read_to_string(vault.join(PUBLIC_KEY_FILE)).unwrap();
    assert!(verifies(&output, &public));

    let again = run(&options, &[&vault, &input, &output]);
    assert_eq!(again.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&again.stderr).contains("output-exists"));

    let signed_input = run(&options, &[&vault, &output, &work.join("twice.rpm")]);
    assert_eq!(signed_input.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&signed_input.stderr).contains("already-signed"));
    let resign = [&options[..], &["--resign"]].concat();
    let resigned = run(&resign, &[&vault, &output, &work.join("twice.rpm")]);
    assert!(
        resigned.status.success(),
        "{}",
        String::from_utf8_lossy(&resigned.stderr)
    );

    let usage = run(&[], &[&vault, &input, &work.join("third.rpm")]);
    assert_eq!(usage.status.code(), Some(2));
    assert!(!work.join("third.rpm").exists());
}

//! Pattern: Arrange-Act-Assert (the tool `fs-vault-sign-files`: a test vault is made on the first use, two files are signed, both
//! `.asc` pass the verify operator with the public key of the vault; an existing `.asc` is refused and a second run reuses the key).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use fs_core_operators::{Operator, Outcome};
use fs_operator_signature_openpgp::{KeyExpiry, OpenPgpSignature, SignatureClaim};

const TOOL: &str = env!("CARGO_BIN_EXE_fs-vault-sign-files");

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A new folder under the target folder of cargo (never the system temp folder).
fn folder(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "sign-files-{name}-{}-{}",
        std::process::id(),
        now()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(arguments: &[&Path]) -> Output {
    Command::new(TOOL)
        .args(arguments)
        .env("FS_TEST_SIGN_PASSPHRASE", "CANARY-tool-passphrase")
        .output()
        .unwrap()
}

fn verified(
    public: &str,
    file: &Path,
    purpose: &str,
) -> Outcome<fs_operator_signature_openpgp::Fingerprint> {
    let signature = std::fs::read(format!("{}.asc", file.display())).unwrap();
    OpenPgpSignature.decide(&SignatureClaim {
        data: std::fs::read(file).unwrap(),
        signature: Some(signature),
        keys: vec![public.to_owned()],
        at: now() + 5,
        purpose: Some(purpose.to_owned()),
        // a signature made now by a key valid now: the proof reads it the way a published file is read
        key_expiry: KeyExpiry::AtSigning,
    })
}

#[test]
fn two_files_are_signed_and_verify_with_the_public_key_of_the_test_vault() {
    let work = folder("two");
    let vault = work.join("vault");
    let (first, second) = (work.join("a.rpm"), work.join("SHA256SUMS.txt"));
    std::fs::write(&first, b"the bytes of a package").unwrap();
    std::fs::write(&second, b"0123 a.rpm\n").unwrap();
    let flag = Path::new("--passphrase-env");
    let name = Path::new("FS_TEST_SIGN_PASSPHRASE");
    let output = run(&[flag, name, &vault, Path::new("package"), &first, &second]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    let fingerprint = lines[0].rsplit(' ').next().unwrap().to_owned();
    assert_eq!(
        lines[0],
        format!("signed {} fingerprint {fingerprint}", first.display())
    );
    assert_eq!(
        lines[1],
        format!("signed {} fingerprint {fingerprint}", second.display())
    );

    let public = std::fs::read_to_string(vault.join("public-key.asc")).unwrap();
    assert!(public.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    for file in [&first, &second] {
        let Outcome::Yes(found) = verified(&public, file, "package") else {
            panic!("the verify operator refused {}", file.display())
        };
        assert_eq!(found.0, fingerprint);
    }
    let audit = std::fs::read_to_string(vault.join("audit.log")).unwrap();
    assert_eq!(audit.lines().count(), 2);
    for text in [&audit, &public, &stdout] {
        assert!(!text.contains("CANARY") && !text.contains("PRIVATE KEY"));
    }

    // An existing .asc is refused before anything is signed.
    let third = work.join("b.rpm");
    std::fs::write(&third, b"other bytes").unwrap();
    let refused = run(&[&vault, Path::new("package"), &third, &first]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(!Path::new(&format!("{}.asc", third.display())).exists());

    // A second run opens the same key (no passphrase needed: it is sealed with the key).
    let again = run(&[&vault, Path::new("catalog"), &third]);
    assert!(
        again.status.success(),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    assert!(
        String::from_utf8(again.stdout)
            .unwrap()
            .ends_with(&format!("{fingerprint}\n"))
    );
    assert!(matches!(
        verified(&public, &third, "catalog"),
        Outcome::Yes(_)
    ));
    std::fs::remove_dir_all(&work).unwrap();
}

#[test]
fn an_unknown_purpose_and_a_missing_argument_are_refused() {
    let work = folder("refused");
    let file = work.join("a.txt");
    std::fs::write(&file, b"x").unwrap();
    let unknown = run(&[&work.join("vault"), Path::new("firmware"), &file]);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("purpose-unknown"));
    let usage = run(&[&work.join("vault"), Path::new("package")]);
    assert_eq!(usage.status.code(), Some(2));
    std::fs::remove_dir_all(&work).unwrap();
}

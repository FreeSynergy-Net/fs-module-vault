//! `PinentryAsk` against a fake pinentry program that speaks the Assuan protocol (a shell script written by the test).
//!
//! Pattern: Fake (the program at the fixed path is ours; a real prompt needs a display).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use fs_vault_envelope::{Ask, Purpose};
use fs_vault_pinentry::{PinentryAsk, PinentryPath, test_texts};

/// A pinentry that answers every command with OK and, at GETPIN, either gives `reply` or says the person cancelled.
fn fake(dir: &Path, getpin: &str) -> PinentryPath {
    let script = format!(
        "#!/bin/sh\necho 'OK Pleased to meet you'\nwhile read -r line; do\n  case \"$line\" in\n    GETPIN*) {getpin} ;;\n    BYE*) echo OK; exit 0 ;;\n    *) echo OK ;;\n  esac\ndone\n"
    );
    let path = dir.join("pinentry-fake");
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    PinentryPath::new(path).unwrap()
}

#[test]
fn the_typed_text_is_the_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let ask = PinentryAsk::new(
        fake(dir.path(), "echo 'D vault-pass-1'; echo OK"),
        test_texts(),
    );
    let got = ask.passphrase(Purpose::Unseal).expect("a passphrase");
    assert_eq!(got.expose(), "vault-pass-1");
    assert_eq!(format!("{got:?}"), "Passphrase(<hidden>)");
}

#[test]
fn a_cancel_is_no_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let ask = PinentryAsk::new(
        fake(dir.path(), "echo 'ERR 83886179 Operation cancelled'"),
        test_texts(),
    );
    assert!(ask.passphrase(Purpose::Unseal).is_none());
}

#[test]
fn an_empty_text_is_no_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let ask = PinentryAsk::new(fake(dir.path(), "echo 'D '; echo OK"), test_texts());
    assert!(ask.passphrase(Purpose::Unseal).is_none());
}

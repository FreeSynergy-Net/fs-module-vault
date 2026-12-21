//! `PinentryAsk` against a fake pinentry program that speaks the Assuan protocol (a shell script written by the test).
//!
//! Pattern: Fake (the program at the fixed path is ours; a real prompt needs a display).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use fs_vault_envelope::{Ask, ConfirmLine, Purpose};
use fs_vault_pinentry::{PinentryAsk, PinentryPath, test_texts};

/// The tests write a script and run it at once; a program that is being written while another test forks may not start (ETXTBSY), so
/// these tests run one after the other.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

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
    let _one = serial();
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
    let _one = serial();
    let dir = tempfile::tempdir().unwrap();
    let ask = PinentryAsk::new(
        fake(dir.path(), "echo 'ERR 83886179 Operation cancelled'"),
        test_texts(),
    );
    assert!(ask.passphrase(Purpose::Unseal).is_none());
}

#[test]
fn an_empty_text_is_no_passphrase() {
    let _one = serial();
    let dir = tempfile::tempdir().unwrap();
    let ask = PinentryAsk::new(fake(dir.path(), "echo 'D '; echo OK"), test_texts());
    assert!(ask.passphrase(Purpose::Unseal).is_none());
}

#[test]
fn a_confirm_shows_the_sentence_that_names_the_action() {
    let _one = serial();
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("seen.log");
    let getpin = format!(
        "grep -h SETDESC {0}.cmds >> {0}; echo 'D vault-pass-1'; echo OK",
        log.display()
    );
    // Every command line is kept so the test can read what the prompt was told.
    let script = format!(
        "#!/bin/sh\necho 'OK Pleased to meet you'\nwhile read -r line; do\n  echo \"$line\" >> {0}.cmds\n  case \"$line\" in\n    GETPIN*) {getpin} ;;\n    BYE*) echo OK; exit 0 ;;\n    *) echo OK ;;\n  esac\ndone\n",
        log.display()
    );
    let path = dir.path().join("pinentry-log");
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ask = PinentryAsk::new(PinentryPath::new(path).unwrap(), test_texts());
    let sentence =
        ConfirmLine::new("Allow door runner:fs-module-broadcast to read Mail login").unwrap();
    let got = ask
        .confirm(&sentence, std::time::Duration::from_secs(30))
        .expect("a passphrase");
    assert_eq!(got.expose(), "vault-pass-1");
    let seen = std::fs::read_to_string(&log).unwrap();
    assert!(seen.contains("runner:fs-module-broadcast"), "{seen}");
    assert!(seen.contains("Mail"), "{seen}");
    let commands = std::fs::read_to_string(format!("{}.cmds", log.display())).unwrap();
    assert!(
        commands.contains("SETTIMEOUT 30"),
        "the prompt closes itself: {commands}"
    );
}

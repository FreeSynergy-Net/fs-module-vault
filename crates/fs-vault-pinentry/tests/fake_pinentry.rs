//! `PinentryAsk` against a fake pinentry program that speaks the Assuan protocol (a shell script written by the test).
//!
//! Pattern: Fake (the program at the fixed path is ours; a real prompt needs a display).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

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

/// A pinentry that ignores SETTIMEOUT and never answers GETPIN; it writes its own process id so the test can look whether it is gone.
#[test]
fn a_prompt_that_ignores_its_timeout_is_ended_at_the_deadline() {
    let _one = serial();
    let dir = tempfile::tempdir().unwrap();
    let pidfile = dir.path().join("pid");
    let script = format!(
        "#!/bin/sh\necho $$ > {0}\necho 'OK hi'\nwhile read -r line; do\n  case \"$line\" in\n    GETPIN*) exec sleep 600 ;;\n    *) echo OK ;;\n  esac\ndone\n",
        pidfile.display()
    );
    let path = dir.path().join("pinentry-stuck");
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ask = PinentryAsk::new(PinentryPath::new(path).unwrap(), test_texts())
        .with_wait(Duration::from_secs(1))
        .with_grace(Duration::from_millis(300));
    let started = std::time::Instant::now();
    assert!(ask.passphrase(Purpose::Unseal).is_none());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the call returns at the deadline"
    );
    let pid = std::fs::read_to_string(&pidfile).unwrap();
    assert!(
        !Path::new(&format!("/proc/{}", pid.trim())).exists(),
        "the child process is gone, not left on the screen"
    );
}

fn scripted(dir: &Path, getpin: &str) -> PinentryPath {
    fake(dir, getpin)
}

#[test]
fn an_over_long_data_line_is_refused_not_cut() {
    let _one = serial();
    let dir = tempfile::tempdir().unwrap();
    let long = "a".repeat(1500);
    let ask = PinentryAsk::new(
        scripted(dir.path(), &format!("echo 'D {long}'; echo OK")),
        test_texts(),
    );
    assert!(ask.passphrase(Purpose::Unseal).is_none());
}

#[test]
fn more_data_than_the_cap_in_many_lines_is_refused() {
    let _one = serial();
    let dir = tempfile::tempdir().unwrap();
    let line = "b".repeat(900);
    let getpin = format!("for i in 1 2 3 4 5 6; do echo 'D {line}'; done; echo OK");
    let ask = PinentryAsk::new(scripted(dir.path(), &getpin), test_texts());
    assert!(ask.passphrase(Purpose::Unseal).is_none());
}

#[test]
fn a_line_just_inside_the_limit_is_taken_whole() {
    let _one = serial();
    let dir = tempfile::tempdir().unwrap();
    let text = "c".repeat(900);
    let ask = PinentryAsk::new(
        scripted(dir.path(), &format!("echo 'D {text}'; echo OK")),
        test_texts(),
    );
    let got = ask.passphrase(Purpose::Unseal).expect("a passphrase");
    assert_eq!(got.expose(), text);
}

/// A pinentry that starts a helper of its own (a background sleep) and then hangs: the end reaches the helper too.
#[test]
fn the_end_reaches_a_helper_the_prompt_started() {
    let _one = serial();
    let dir = tempfile::tempdir().unwrap();
    let pidfile = dir.path().join("helper");
    let script = format!(
        "#!/bin/sh\nsleep 600 &\necho $! > {0}\necho 'OK hi'\nwhile read -r line; do\n  case \"$line\" in\n    GETPIN*) wait ;;\n    *) echo OK ;;\n  esac\ndone\n",
        pidfile.display()
    );
    let path = dir.path().join("pinentry-forking");
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ask = PinentryAsk::new(PinentryPath::new(path).unwrap(), test_texts())
        .with_wait(Duration::from_secs(1))
        .with_grace(Duration::from_millis(300));
    assert!(ask.passphrase(Purpose::Unseal).is_none());
    let pid = std::fs::read_to_string(&pidfile).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid.trim())).unwrap_or_default();
    assert!(
        stat.is_empty() || stat.contains(") Z "),
        "the helper of the prompt is gone: {stat}"
    );
}

/// A pinentry that answers, leaves cleanly at BYE, but leaves a helper behind: the helper is ended with the session (K-b).
#[test]
fn a_helper_left_behind_by_a_clean_leave_is_ended() {
    let _one = serial();
    let dir = tempfile::tempdir().unwrap();
    let pidfile = dir.path().join("helper");
    let script = format!(
        "#!/bin/sh\nsleep 600 >/dev/null &\necho $! > {0}\necho 'OK hi'\nwhile read -r line; do\n  case \"$line\" in\n    GETPIN*) echo 'D secret-1'; echo OK ;;\n    BYE*) echo OK; exit 0 ;;\n    *) echo OK ;;\n  esac\ndone\n",
        pidfile.display()
    );
    let path = dir.path().join("pinentry-leaving");
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ask = PinentryAsk::new(PinentryPath::new(path).unwrap(), test_texts());
    assert_eq!(
        ask.passphrase(Purpose::Unseal).expect("typed").expose(),
        "secret-1"
    );
    let pid = std::fs::read_to_string(&pidfile).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid.trim())).unwrap_or_default();
    assert!(
        stat.is_empty() || stat.contains(") Z "),
        "the helper is gone: {stat}"
    );
}

/// A terminal pinentry puts the terminal right when it is told TERM: it gets the chance before the kill.
#[test]
fn the_polite_signal_comes_before_the_kill() {
    let _one = serial();
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("restored");
    let script = format!(
        "#!/bin/sh\ntrap 'echo done > {0}; exit 0' TERM\necho 'OK hi'\nwhile read -r line; do\n  case \"$line\" in\n    GETPIN*) echo 'D x'; echo OK ;;\n    BYE*) sleep 5 & wait ;;\n    *) echo OK ;;\n  esac\ndone\n",
        marker.display()
    );
    let path = dir.path().join("pinentry-terminal");
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ask = PinentryAsk::new(PinentryPath::new(path).unwrap(), test_texts());
    assert!(ask.passphrase(Purpose::Unseal).is_some());
    assert!(
        marker.exists(),
        "the program was told to leave before it was killed"
    );
}

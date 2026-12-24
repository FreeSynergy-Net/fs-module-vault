//! The tty flavour: the prompt is told the terminal of the service itself (`OPTION ttyname`, `OPTION ttytype`) BEFORE it is asked anything, and a
//! terminal that is not of the plain shape is refused before it can reach the protocol (a hostile row: no line smuggled, no file outside `/dev`).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use fs_vault_envelope::{Ask, ConfirmLine};
use fs_vault_pinentry::{PinentryAsk, PinentryPath, test_texts};

#[test]
fn the_terminal_options_come_first_and_name_the_given_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("cmds");
    let script = format!(
        "#!/bin/sh\necho \"TERM=${{TERM:-unset}}\" > {0}.term\necho 'OK hi'\nwhile read -r line; do\n  echo \"$line\" >> {0}\n  case \"$line\" in\n    GETPIN*) echo 'D pw'; echo OK ;;\n    BYE*) echo OK; exit 0 ;;\n    *) echo OK ;;\n  esac\ndone\n",
        log.display()
    );
    let path = dir.path().join("pinentry-log");
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ask = PinentryAsk::new(PinentryPath::new(path).unwrap(), test_texts())
        .with_terminal_for_tests("/dev/pts/7", "xterm")
        .expect("a plain terminal");
    let line = ConfirmLine::new("Allow the runner to read Mail login").unwrap();
    assert!(ask.confirm(&line, Duration::from_secs(5)).is_some());
    let seen = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = seen.lines().collect();
    assert_eq!(lines[0], "OPTION ttyname=/dev/pts/7", "{seen}");
    assert_eq!(lines[1], "OPTION ttytype=xterm", "{seen}");
    assert!(
        lines[2].starts_with("SETDESC"),
        "the options come before any question: {seen}"
    );
    // The only TERM the program gets is the checked type of the terminal it draws on, never the inherited one.
    let term = std::fs::read_to_string(format!("{}.term", log.display())).unwrap();
    assert_eq!(term.trim(), "TERM=xterm");
}

#[test]
fn a_terminal_that_is_no_plain_terminal_never_reaches_the_prompt() {
    let ask = || PinentryAsk::new(PinentryPath::standard(), test_texts());
    for bad in [
        "/tmp/evil",
        "/dev/null",
        "/dev/pts/1\nGETPIN",
        "/dev/pts/../../etc/passwd",
        "/dev/pts/1 extra",
    ] {
        assert!(
            ask().with_terminal_for_tests(bad, "xterm").is_none(),
            "{bad:?}"
        );
    }
    assert!(
        ask()
            .with_terminal_for_tests("/dev/pts/1", "x\nBYE")
            .is_none()
    );
}

/// On the terminal of the service the prompt is no group leader (job control would stop it): it is still ended at the deadline.
#[test]
fn a_prompt_on_the_terminal_that_ignores_its_timeout_is_still_ended() {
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
        .with_terminal_for_tests("/dev/pts/7", "xterm")
        .unwrap()
        .with_wait(Duration::from_secs(1))
        .with_grace(Duration::from_millis(300));
    let started = std::time::Instant::now();
    assert!(ask.passphrase(fs_vault_envelope::Purpose::Unseal).is_none());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the call returns at the deadline"
    );
    let pid = std::fs::read_to_string(&pidfile).unwrap();
    assert!(
        !std::path::Path::new(&format!("/proc/{}", pid.trim())).exists(),
        "the program is gone, not left on the screen"
    );
    // The end signals the program, never the group of the service: this test process is still here.
    assert!(std::path::Path::new(&format!("/proc/{}", std::process::id())).exists());
}

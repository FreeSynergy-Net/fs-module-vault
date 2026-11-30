//! `SystemPeers`: who is a program of the trusted path, and who is not (fail closed).
//!
//! Pattern: Specification test – the shape of the path, then the check of the places; every refusal is told apart.
#[cfg(unix)]
use std::path::Path;

use fs_rpc::Caller;
#[cfg(unix)]
use fs_trusted_path::SystemPlaces;
#[cfg(unix)]
use fs_vault_service::exe_identity::program_of_exe;
use fs_vault_service::{PeerSource, SystemPeers};

#[cfg(unix)]
fn id(p: &str) -> Option<String> {
    program_of_exe(Path::new(p)).map(|i| i.as_str().to_owned())
}

#[cfg(target_os = "linux")]
#[test]
fn the_test_process_itself_comes_from_target_and_has_no_identity() {
    let exe = std::fs::read_link("/proc/self/exe").unwrap();
    assert!(
        !exe.starts_with("/usr/"),
        "precondition: built in target/: {exe:?}"
    );
    assert_eq!(
        SystemPeers::standard().identify_pid(std::process::id()),
        None
    );
    assert_eq!(SystemPeers::standard().identify(&exe), None);
}

#[test]
fn a_caller_without_a_pid_has_no_identity() {
    let caller = Caller::new("1000", Some("user".into()));
    assert_eq!(caller.pid(), None);
    assert_eq!(SystemPeers::standard().program_of(&caller), None);
}

#[test]
fn a_pid_that_does_not_exist_has_no_identity() {
    assert_eq!(SystemPeers::standard().identify_pid(u32::MAX - 1), None);
}

/// Without `/proc` (Windows, macOS) no pid has an identity, not even the test process itself (fail closed).
#[cfg(not(target_os = "linux"))]
#[test]
fn without_proc_every_pid_has_no_identity() {
    assert_eq!(
        SystemPeers::standard().identify_pid(std::process::id()),
        None
    );
    assert_eq!(
        fs_vault_service::exe_identity::exe_of_pid(std::process::id()),
        None
    );
}

#[cfg(unix)]
#[test]
fn the_shape_of_the_path_gives_the_identity() {
    assert_eq!(
        id("/usr/libexec/freesynergy/modules/broadcast/service").as_deref(),
        Some("module:broadcast")
    );
    assert_eq!(
        id("/usr/bin/fs-starter").as_deref(),
        Some("program:fs-starter")
    );
}

#[cfg(unix)]
#[test]
fn every_other_shape_has_none() {
    for p in [
        "/usr/bin",
        "/usr/bin/",
        "/usr/bin/a/b",
        "/usr/binx/prog",
        "/usr/bin-evil/prog",
        "/tmp/usr/bin/prog",
        "/usr/local/bin/prog",
        "usr/bin/prog",
        "/usr/bin/Prog",
        "/usr/bin/with space",
        "/usr/libexec/freesynergy/modules",
        "/usr/libexec/freesynergy/modules/broadcast",
        "/usr/libexec/freesynergy/modules/broadcast/other",
        "/usr/libexec/freesynergy/modules/broadcast/service/extra",
        "/usr/libexec/freesynergy/modules-x/broadcast/service",
        "/usr/libexec/freesynergy/modulesx/broadcast/service",
        "/usr/libexec/freesynergy/modules/Broad_cast/service",
        "/usr/share/freesynergy/broadcast/service",
    ] {
        assert_eq!(id(p), None, "{p}");
    }
}

#[cfg(unix)]
#[test]
fn a_deleted_file_has_none() {
    // `readlink /proc/<pid>/exe` of a program whose file was replaced or removed: the space makes the name no `ProgramId`.
    assert_eq!(id("/usr/bin/fs-starter (deleted)"), None);
    assert_eq!(
        id("/usr/libexec/freesynergy/modules/broadcast/service (deleted)"),
        None
    );
}

/// The shape fits, but the file is not there: the check of the places must say no (a lax `identify` says yes).
#[cfg(unix)]
#[test]
fn the_shape_alone_is_not_enough() {
    let p = Path::new("/usr/bin/fs-no-such-program-for-the-vault-test");
    assert!(program_of_exe(p).is_some(), "precondition: the shape fits");
    assert_eq!(SystemPeers::standard().identify(p), None);
}

/// Positive control: a real packaged program is an identity, where this system's places pass the check.
#[cfg(unix)]
#[test]
fn a_packaged_program_is_an_identity() {
    let p = Path::new("/usr/bin/ls");
    if SystemPlaces::standard().check(p).is_err() {
        eprintln!("skipped: /usr/bin/ls does not pass the places check on this system");
        return;
    }
    assert_eq!(
        SystemPeers::standard()
            .identify(p)
            .map(|i| i.as_str().to_owned())
            .as_deref(),
        Some("program:ls")
    );
}

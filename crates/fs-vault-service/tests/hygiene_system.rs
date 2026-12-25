//! `SystemHygiene`: who is a program of the trusted path, and who is not (fail closed).
//!
//! Pattern: Specification test – the shape of the path, then the check of the places; every refusal is told apart.
#[cfg(unix)]
use std::path::Path;

use fs_kernel_os::link::Caller;
#[cfg(unix)]
use fs_kernel_trusted_path::SystemPlaces;
#[cfg(target_os = "linux")]
use fs_vault_service::program_file::runs_from;
#[cfg(unix)]
use fs_vault_service::program_file::{program_of_exe, same_file};
use fs_vault_service::{HygieneSource, SystemHygiene};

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
        SystemHygiene::standard().identify_pid(std::process::id()),
        None
    );
    assert_eq!(SystemHygiene::standard().identify(&exe), None);
}

#[test]
fn a_caller_without_a_pid_has_no_identity() {
    let caller = Caller::made_up("1000", Some("user".into()));
    assert_eq!(caller.pid(), None);
    assert_eq!(SystemHygiene::standard().look(&caller), None);
}

#[test]
fn a_pid_that_does_not_exist_has_no_identity() {
    assert_eq!(SystemHygiene::standard().identify_pid(u32::MAX - 1), None);
}

/// Without `/proc` (Windows, macOS) no pid has an identity, not even the test process itself (fail closed).
#[cfg(not(target_os = "linux"))]
#[test]
fn without_proc_every_pid_has_no_identity() {
    assert_eq!(
        SystemHygiene::standard().identify_pid(std::process::id()),
        None
    );
    assert_eq!(
        fs_vault_service::program_file::exe_of_pid(std::process::id()),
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
        "/usr/bin/../x",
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
    // `readlink /proc/<pid>/exe` of a program whose file was replaced or removed: the space makes the name no `ProgramFile`.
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
    assert_eq!(SystemHygiene::standard().identify(p), None);
}

/// The system looks like a standard Linux for this test: `/usr/bin/ls` exists and passes the check of the places. Where it does
/// not (a system without `/usr/bin`, owned by a user), the test must not pass in silence: it fails with the reason, unless
/// `FS_VAULT_TEST_NONSTANDARD_USR=1` says "this machine is known to be so", then it says so on stderr and returns. Reason for
/// "hard by default": a runner with other rights would otherwise hide that the positive probe never ran.
#[cfg(unix)]
fn usr_bin_passes(p: &Path) -> bool {
    match SystemPlaces::standard().check(p) {
        Ok(()) => true,
        Err(e) => {
            assert!(
                std::env::var_os("FS_VAULT_TEST_NONSTANDARD_USR").is_some(),
                "positive probe cannot run: {} does not pass the places check ({e:?}); set FS_VAULT_TEST_NONSTANDARD_USR=1 on a known non-standard machine",
                p.display()
            );
            eprintln!(
                "SKIPPED (declared non-standard /usr): {} fails the places check",
                p.display()
            );
            false
        }
    }
}

/// Finding, pinned: `Path` drops a `.` in the middle, so `/usr/bin/./ls` has the identity of `/usr/bin/ls`. This is no bypass: it
/// names the same file, and `readlink /proc/<pid>/exe` never returns such a path. (`..` is refused, see the table above.)
#[cfg(unix)]
#[test]
fn a_dot_in_the_path_names_the_same_file() {
    assert!(usr_bin_passes(Path::new("/usr/bin/ls")));
    let peers = SystemHygiene::standard();
    assert_eq!(
        peers.identify(Path::new("/usr/bin/./ls")),
        peers.identify(Path::new("/usr/bin/ls"))
    );
}

/// Positive control: a real packaged program is an identity, where this system's places pass the check.
#[cfg(unix)]
#[test]
fn a_packaged_program_is_an_identity() {
    let p = Path::new("/usr/bin/ls");
    if !usr_bin_passes(p) {
        return;
    }
    assert_eq!(
        SystemHygiene::standard()
            .identify(p)
            .map(|i| i.as_str().to_owned())
            .as_deref(),
        Some("program:ls")
    );
}

/// `dev`+`ino`: a file is the same as itself, and not the same as another file (a copy has another inode).
#[cfg(unix)]
#[test]
fn same_file_compares_device_and_inode() {
    let dir = std::env::temp_dir().join(format!("fs-vault-same-file-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (a, b) = (dir.join("a"), dir.join("b"));
    std::fs::write(&a, b"x").unwrap();
    std::fs::copy(&a, &b).unwrap();
    let (ma, mb) = (
        std::fs::metadata(&a).unwrap(),
        std::fs::metadata(&b).unwrap(),
    );
    assert!(same_file(&ma, &std::fs::symlink_metadata(&a).unwrap()));
    assert!(!same_file(&ma, &mb), "a copy is another file");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A running process whose file is not the file at the claimed path has none (the case a mount namespace makes; here without
/// one: the test process runs from `target/`, the claimed path is the packaged `/usr/bin/ls`).
#[cfg(target_os = "linux")]
#[test]
fn a_process_that_runs_another_file_than_the_claimed_path_is_refused() {
    let me = std::process::id();
    let ls = Path::new("/usr/bin/ls");
    if !usr_bin_passes(ls) {
        return;
    }
    assert!(!runs_from(me, ls));
    let own = std::fs::read_link("/proc/self/exe").unwrap();
    assert!(runs_from(me, &own), "positive: own file at own path");
    assert!(!runs_from(u32::MAX - 1, &own), "no such process");
}

/// Positive: a real child that runs `/usr/bin/sleep` is `program:sleep` end to end (pid, link, places, dev+ino).
#[cfg(target_os = "linux")]
#[test]
fn a_real_child_of_a_packaged_program_has_its_identity() {
    let p = Path::new("/usr/bin/sleep");
    if !usr_bin_passes(p) {
        return;
    }
    let mut child = std::process::Command::new(p).arg("5").spawn().unwrap();
    let got = SystemHygiene::standard()
        .identify_pid(child.id())
        .map(|i| i.as_str().to_owned());
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(got.as_deref(), Some("program:sleep"));
}

/// The real attack (K-A1): in a mount namespace a copy is bind-mounted over `/usr/bin/true`; `readlink` says `/usr/bin/true`, the
/// file run is another. Needs `unshare -Urm` (user namespaces allowed); run with `--ignored`. Where it cannot run it fails with
/// the reason, it is then NOT proven on that machine.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs unshare -Urm (unprivileged user namespaces)"]
fn a_bind_mounted_fake_over_a_packaged_path_is_refused() {
    let dir = std::env::temp_dir().join(format!("fs-vault-ns-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fake = dir.join("fake");
    std::fs::copy("/usr/bin/sleep", &fake).unwrap();
    let script = format!(
        "mount --bind {} /usr/bin/true && exec /usr/bin/true 5",
        fake.display()
    );
    let mut child = std::process::Command::new("unshare")
        .args(["-Urm", "sh", "-c", &script])
        .spawn()
        .expect("unshare is needed for this test");
    std::thread::sleep(std::time::Duration::from_millis(1000));
    let claimed = std::fs::read_link(format!("/proc/{}/exe", child.id()));
    let identity = SystemHygiene::standard().identify_pid(child.id());
    let _ = child.kill();
    let _ = child.wait();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        claimed.as_deref().ok(),
        Some(Path::new("/usr/bin/true")),
        "precondition: the attack shows the packaged path (else the namespace did not work)"
    );
    assert_eq!(identity, None);
}

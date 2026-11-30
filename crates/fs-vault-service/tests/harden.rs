//! `harden_process`: the process is not dumpable afterwards (own test binary: it changes the whole process).
//!
//! Pattern: State check – ask the kernel before and after.
use fs_vault_service::{harden_process, is_hardened};

#[cfg(target_os = "linux")]
#[test]
fn after_harden_the_process_is_not_dumpable() {
    assert!(!is_hardened(), "precondition: a test process is dumpable");
    assert!(harden_process().unwrap(), "linux does the work");
    assert!(is_hardened());
    // `PR_GET_DUMPABLE` is the belt; this kernel also tells it in `/proc/self/status` if it has the field.
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    if let Some(line) = status.lines().find(|l| l.starts_with("Dumpable:")) {
        assert_eq!(line.split_whitespace().nth(1), Some("0"), "{line}");
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn elsewhere_it_is_a_documented_no_op() {
    assert!(!harden_process().unwrap());
    assert!(!is_hardened());
}

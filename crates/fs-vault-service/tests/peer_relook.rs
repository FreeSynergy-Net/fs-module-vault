//! The re-look at the peer before every call that releases or changes material: an `exec` after the accept keeps the socket, so the process that
//! connected must still be the process and the program that connected. A change, a vanished process, a reused pid or an unreadable `/proc` refuses
//! with the answer of a stranger, and stays refused.
//!
//! Pattern: Specification over real processes (Linux: `/proc`) and over a scripted guard (the service's calls).

mod common;

use std::cell::Cell;
use std::rc::Rc;

use common::{START, serve};
use fs_kernel_interfaces::vault::conformance::{Sender, sender_stamp, standard_world};
use fs_kernel_interfaces::vault::{Purpose, VaultReason};
use fs_kernel_types::{CheckedName, ObjectId, SecretId};
use fs_vault_service::peer_watch::PeerGuard;
use fs_vault_service::{ServeFlaw, WireSpec};

fn id(n: u8) -> SecretId {
    SecretId::new(ObjectId([n; 16]))
}
fn purpose() -> Purpose {
    Purpose::parse("deploy.broadcast-start").unwrap()
}
fn stamp() -> fs_kernel_interfaces::object::Stamped {
    sender_stamp(Sender::Person, fs_kernel_types::Utc::from_millis(START))
}
fn broadcast() -> WireSpec<'static> {
    WireSpec {
        kind: "runner",
        package: "fs-module-broadcast",
        part: "",
    }
}

/// A guard the test flips by hand.
struct Flip(Cell<bool>);
impl PeerGuard for Flip {
    fn unchanged(&self) -> bool {
        self.0.get()
    }
}

#[test]
fn a_call_that_releases_material_is_refused_once_the_peer_changed() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let guard = Rc::new(Flip(Cell::new(true)));
    let root = vault.connection_watched(guard.clone());
    let access = futures::executor::block_on(root.introduce_spec(&broadcast())).unwrap();
    // The peer is the same: the lease is given.
    assert!(futures::executor::block_on(access.lease(&id(1), &purpose(), &stamp())).is_ok());
    // The peer exec'd into another program: the same call is refused, as a stranger is.
    guard.0.set(false);
    let refused = futures::executor::block_on(access.lease(&id(1), &purpose(), &stamp()));
    assert_eq!(
        refused.err().map(|d| d.reason()),
        Some(VaultReason::NoAccess)
    );
}

#[test]
fn an_introduce_by_a_changed_peer_is_refused() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let root = vault.connection_watched(Rc::new(Flip(Cell::new(false))));
    let refused = futures::executor::block_on(root.introduce_spec(&broadcast()));
    assert_eq!(
        refused.err().map(|d| d.reason()),
        Some(VaultReason::NoAccess)
    );
}

#[test]
fn a_root_nobody_gave_a_guard_refuses_a_releasing_call() {
    // The default of a root is fail closed: only the connection factory (with a guard of the system) opens it.
    use fs_vault_service::ServedRoot;
    let vault = serve(&standard_world(), ServeFlaw::None);
    let root = ServedRoot::with_flaws(
        vault.core.clone(),
        vault.catalog.clone(),
        Rc::new(fs_vault_service::fakes::FixedLife(30)),
        Rc::new(vault.clock.clone()),
        fs_kernel_interfaces::vault::VaultSettings::standard(),
        Some(fs_vault_service::ProgramFile::new("module:test").unwrap()),
        vault.flaws,
    );
    let refused = futures::executor::block_on(root.introduce_spec(&broadcast()));
    assert_eq!(
        refused.err().map(|d| d.reason()),
        Some(VaultReason::NoAccess)
    );
}

/// Review C4.1: no action skips the look (labels are Sensitive): the list of exceptions is gone and `looked` asks the guard unconditionally.
#[test]
fn no_action_skips_the_look() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    for file in ["served.rs", "served_base.rs", "peer_watch.rs"] {
        let text = std::fs::read_to_string(format!("{dir}/{file}")).unwrap();
        assert!(
            !text.contains("releases_nothing"),
            "{file} still has a skip list"
        );
    }
    let served = std::fs::read_to_string(format!("{dir}/served_base.rs"))
        .unwrap()
        .replace("\r\n", "\n");
    let at = served.find("fn looked(").expect("looked");
    let body = &served[at..at + 200];
    assert!(
        body.contains("if !self.shared.peer_guard.unchanged()"),
        "{body}"
    );
}

#[cfg(target_os = "linux")]
mod real_processes {
    use std::io::Write;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use fs_vault_service::peer_watch::{PeerSnapshot, ProcPeers};

    fn sleeper() -> Child {
        Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .spawn()
            .expect("sleep")
    }

    #[test]
    fn the_same_process_with_the_same_image_passes_every_time() {
        let mut child = sleeper();
        let guard = ProcPeers::guard_of_pid(Some(child.id()));
        assert!(guard.unchanged() && guard.unchanged());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn an_exec_after_the_accept_is_refused_and_stays_refused() {
        // `sh` waits for a line, then replaces itself (same pid) by `sleep`: the open files stay, the program does not.
        let mut child = Command::new("sh")
            .args(["-c", "read x; exec sleep 60"])
            .stdin(Stdio::piped())
            .spawn()
            .expect("sh");
        let guard = ProcPeers::guard_of_pid(Some(child.id()));
        assert!(guard.unchanged(), "before the exec the peer is the same");
        let before = PeerSnapshot::of_pid(child.id()).expect("snapshot");
        child.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while PeerSnapshot::of_pid(child.id()) == Some(before) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!guard.unchanged(), "after the exec the peer is refused");
        assert!(!guard.unchanged(), "and stays refused");
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_reused_pid_with_another_start_time_is_refused() {
        let mut child = sleeper();
        let real = PeerSnapshot::of_pid(child.id()).expect("snapshot");
        let guard = ProcPeers::guard_of_snapshot(real.with_start(1));
        assert!(!guard.unchanged());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_process_that_is_gone_or_never_measured_is_refused() {
        let mut child = sleeper();
        let pid = child.id();
        let guard = ProcPeers::guard_of_pid(Some(pid));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!guard.unchanged(), "gone");
        assert!(
            !ProcPeers::guard_of_pid(None).unchanged(),
            "no pid measured"
        );
        assert!(
            !ProcPeers::guard_of_pid(Some(u32::MAX - 1)).unchanged(),
            "no such process"
        );
    }
}

/// Gate row over the source: every call of the access names its action as its FIRST statement (`self.looked(..)`, or `self.power(..)` which looks first), so a new
/// call cannot be added without the re-look. The row reads `src/served.rs` of this crate.
#[test]
fn every_call_of_the_access_looks_at_the_peer_first() {
    let text =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/served.rs")).unwrap();
    // A Windows checkout has CRLF line ends.
    let text = text.replace("\r\n", "\n");
    let start = text
        .find("impl VaultAccess for ServedAccess")
        .expect("the impl");
    let body = &text[start..];
    let mut seen = 0;
    let mut rest = body;
    while let Some(at) = rest.find("    async fn ") {
        let from = &rest[at..];
        let name_end = from.find('(').unwrap();
        let name = from["    async fn ".len()..name_end].to_owned();
        let open = from.find(" {\n").expect("the body") + 3;
        let first = from[open..].lines().next().unwrap_or("").trim();
        assert!(
            first.starts_with("self.looked(") || first.starts_with("self.power("),
            "`{name}` does not look at the peer first: `{first}`"
        );
        seen += 1;
        rest = &from[open..];
    }
    assert_eq!(seen, 15, "the 15 calls of the access");
}

/// Hygiene that execs the peer WHILE it judges it: the scripted exec between the snapshot and the judgement.
struct ExecDuringLook(Rc<Flip>);
impl fs_vault_service::hygiene::HygieneSource for ExecDuringLook {
    fn look(&self, _: &fs_kernel_os::link::Caller) -> Option<fs_vault_service::ProgramFile> {
        self.0.0.set(false);
        fs_vault_service::ProgramFile::new("module:test")
    }
}

struct Watching(Rc<Flip>);
impl fs_vault_service::peer_watch::PeerWatch for Watching {
    fn guard_for(&self, _: &fs_kernel_os::link::Caller) -> Rc<dyn PeerGuard> {
        self.0.clone()
    }
}

#[test]
fn a_peer_that_execs_between_the_snapshot_and_the_judgement_is_a_stranger_for_good() {
    use fs_vault_service::peer_watch::watched_peer;
    let flip = Rc::new(Flip(Cell::new(true)));
    let caller = fs_kernel_os::link::Caller::made_up("1000", None);
    let (seen, guard) = watched_peer(&ExecDuringLook(flip.clone()), &Watching(flip), &caller);
    assert!(
        seen.is_none(),
        "the program judged is not the one snapshotted"
    );
    assert!(!guard.unchanged());
}

/// Hygiene of a peer that does not change.
struct Plain;
impl fs_vault_service::hygiene::HygieneSource for Plain {
    fn look(&self, _: &fs_kernel_os::link::Caller) -> Option<fs_vault_service::ProgramFile> {
        fs_vault_service::ProgramFile::new("module:test")
    }
}

#[test]
fn a_peer_that_stays_the_same_keeps_its_identity() {
    use fs_vault_service::peer_watch::watched_peer;
    let flip = Rc::new(Flip(Cell::new(true)));
    let caller = fs_kernel_os::link::Caller::made_up("1000", None);
    let (seen, guard) = watched_peer(&Plain, &Watching(flip), &caller);
    assert!(seen.is_some() && guard.unchanged());
}

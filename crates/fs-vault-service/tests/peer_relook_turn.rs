//! The look at the peer AFTER the core's turn (review K3): the value of a lease is released only if the peer is still the same when the turn is over.
//!
//! Pattern: Specification over a scripted, counting guard.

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

/// A guard that answers `true` for the first `ok_for` looks and `false` after, and counts every look.
struct Counting {
    looks: Cell<usize>,
    ok_for: Cell<usize>,
}
impl PeerGuard for Counting {
    fn unchanged(&self) -> bool {
        let n = self.looks.get();
        self.looks.set(n + 1);
        n < self.ok_for.get()
    }
}

/// Review K3: the value is released only if the peer is still the same AFTER the core's turn too. The row measures how many looks a whole
/// lease-and-use takes with a guard that never changes, then lets the guard turn at exactly the LAST look (the one after the turn): the use is
/// refused as a stranger's. A source that skips the last look hands the value out and turns the row red.
#[test]
fn a_peer_that_changes_during_the_core_turn_gets_no_value() {
    let run = |ok_for: usize| {
        let vault = serve(&standard_world(), ServeFlaw::None);
        let guard = Rc::new(Counting {
            looks: Cell::new(0),
            ok_for: Cell::new(ok_for),
        });
        let root = vault.connection_watched(guard.clone());
        let access = futures::executor::block_on(root.introduce_spec(&broadcast())).unwrap();
        let lease =
            futures::executor::block_on(access.lease(&id(1), &purpose(), &stamp())).unwrap();
        let used = futures::executor::block_on(lease.material());
        (guard.looks.get(), used.map(|_| ()))
    };
    let (total, whole) = run(usize::MAX);
    assert!(whole.is_ok(), "an unchanged peer gets the value");
    // introduce, lease, the look before the core's turn, the look after it: a source that skips the last one makes it 3.
    assert_eq!(total, 4, "four looks in one lease and use");
    let (_, last_turned) = run(total - 1);
    assert_eq!(
        last_turned.err().map(|d| d.reason()),
        Some(VaultReason::NoAccess),
        "the look AFTER the core's turn refuses"
    );
}

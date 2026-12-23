//! Card K1 (advisor 3): the re-look covers `list` and `meta` on the WIRE side of the service. A management field lists while the peer is the
//! same; after the peer changed, `list` and `meta` answer as a stranger (`NoAccess`) too: labels are Sensitive.
//!
//! Pattern: Specification over a scripted guard.

mod common;

use std::cell::Cell;
use std::rc::Rc;

use common::{START, serve};
use fs_kernel_interfaces::object::Stamped;
use fs_kernel_interfaces::vault::VaultReason;
use fs_kernel_interfaces::vault::conformance::{Sender, sender_stamp, standard_world};
use fs_kernel_types::{ObjectId, SecretId};
use fs_vault_service::peer_watch::PeerGuard;
use fs_vault_service::{ServeFlaw, WireSpec};

struct Flip(Cell<bool>);
impl PeerGuard for Flip {
    fn unchanged(&self) -> bool {
        self.0.get()
    }
}

fn stamp() -> Stamped {
    sender_stamp(Sender::Person, fs_kernel_types::Utc::from_millis(START))
}

#[test]
fn list_and_meta_are_refused_once_the_peer_changed() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let guard = Rc::new(Flip(Cell::new(true)));
    let root = vault.connection_watched(guard.clone());
    let manager = futures::executor::block_on(root.introduce_spec(&WireSpec {
        kind: "person-field",
        package: "fs-vaults",
        part: "vault-list",
    }))
    .unwrap();
    assert!(
        futures::executor::block_on(manager.list(&stamp())).is_ok(),
        "the same peer lists"
    );
    guard.0.set(false);
    let listed = futures::executor::block_on(manager.list(&stamp()));
    assert_eq!(
        listed.err().map(|d| d.reason()),
        Some(VaultReason::NoAccess)
    );
    let meta =
        futures::executor::block_on(manager.meta(&SecretId::new(ObjectId([1; 16])), &stamp()));
    assert_eq!(meta.err().map(|d| d.reason()), Some(VaultReason::NoAccess));
}

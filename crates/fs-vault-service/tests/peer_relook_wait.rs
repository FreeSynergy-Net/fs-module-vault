//! The re-look AFTER the wait for the person: a verb that asks for consent can wait minutes; an `exec` in that time must not get the material. The guard turns
//! false while the person is asked, the verb is refused with the stranger's answer, the proof is dropped unused, and nothing was shown or changed.
//!
//! Pattern: Specification over a consent that flips the guard during `require` (the scripted exec in the middle of the wait).

mod common;

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;

use async_trait::async_trait;
use common::{START, serve};
use fs_kernel_interfaces::vault::conformance::{Sender, sender_stamp, standard_world};
use fs_kernel_interfaces::vault::{VaultDenied, VaultReason};
use fs_kernel_types::{ObjectId, SecretId};
use fs_vault::{Action, ConnectionId, Spent};
use fs_vault_service::consent::{Consent, Wanted};
use fs_vault_service::fakes::ScriptedProof;
use fs_vault_service::peer_watch::PeerGuard;
use fs_vault_service::{ConsentLimits, FreshProof, Hardened, ServeFlaw, WireSpec};

struct Flip(Cell<bool>);
impl PeerGuard for Flip {
    fn unchanged(&self) -> bool {
        self.0.get()
    }
}

/// A consent where the peer execs while the person is asked: the guard is false when `require` ends (when `armed`).
struct ExecWhileAsked {
    inner: Rc<FreshProof>,
    guard: Rc<Flip>,
    armed: Cell<bool>,
}

#[async_trait(?Send)]
impl Consent for ExecWhileAsked {
    async fn require(&self, wanted: Wanted) -> Result<Spent, VaultDenied> {
        let proof = self.inner.require(wanted).await;
        if self.armed.get() {
            self.guard.0.set(false);
        }
        proof
    }
}

fn entry(n: u8) -> SecretId {
    SecretId::new(ObjectId([n; 16]))
}

fn stamp() -> fs_kernel_interfaces::object::Stamped {
    sender_stamp(Sender::Person, fs_kernel_types::Utc::from_millis(START))
}

fn manager() -> WireSpec<'static> {
    WireSpec {
        kind: "person-field",
        package: "fs-vaults",
        part: "vault-list",
    }
}

#[test]
fn a_peer_that_execs_while_the_person_is_asked_gets_nothing_shown_and_nothing_marked() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let guard = Rc::new(Flip(Cell::new(true)));
    let inner = Rc::new(FreshProof::new(
        vault.core.clone(),
        Arc::new(ScriptedProof(true)),
        ConsentLimits::standard(),
        Rc::new(vault.clock.clone()),
        Hardened::for_tests(),
    ));
    let consent = Rc::new(ExecWhileAsked {
        inner,
        guard: guard.clone(),
        armed: Cell::new(true),
    });
    let root = Rc::new(
        fs_vault_service::ServedRoot::with_flaws(
            vault.core.clone(),
            vault.catalog.clone(),
            Rc::new(fs_vault_service::fakes::FixedLife(30)),
            Rc::new(vault.clock.clone()),
            fs_kernel_interfaces::vault::VaultSettings::standard(),
            Some(fs_vault_service::ProgramFile::new("module:test").unwrap()),
            vault.flaws,
        )
        .with_consent(consent.clone(), ConnectionId::new(1))
        .with_peer_guard(guard.clone()),
    );
    let access = futures::executor::block_on(root.introduce_spec(&manager())).unwrap();
    // The guard is still true when the call starts; it turns false while the person is asked.
    let refused = futures::executor::block_on(access.show_once(&entry(1), &stamp()));
    assert_eq!(
        refused.err().map(|d| d.reason()),
        Some(VaultReason::NoAccess),
        "the stranger's answer"
    );
    assert!(
        !vault
            .audit
            .lines
            .borrow()
            .iter()
            .any(|l| l.action == Action::ShowOnce),
        "no value was shown"
    );
    // Nothing was marked shown: with the peer the same again (guard back, no second exec), the display works once.
    guard.0.set(true);
    consent.armed.set(false);
    let shown = futures::executor::block_on(access.show_once(&entry(1), &stamp()));
    assert!(
        shown.is_ok(),
        "the entry was not marked shown by the refused call"
    );
}

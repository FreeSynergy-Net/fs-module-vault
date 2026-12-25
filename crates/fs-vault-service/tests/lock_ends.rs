//! V-M2 (full security review): the lock of the wire asks the peer guard, writes its audit line, closes the vault and ends the process
//! as the contract says; a stranger's lock does none of it.
//!
//! Pattern: Integration test over the served root with the ender of the process replaced (the test process must not end).

mod common;

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use common::serve;
use fs_kernel_interfaces::vault::conformance::standard_world;
use fs_vault::Action;
use fs_vault_service::peer_watch::{Always, PeerGuard, Refusing};
use fs_vault_service::{ServeFlaw, ServedRoot};

fn root(vault: &common::Served, guard: Rc<dyn PeerGuard>) -> ServedRoot {
    ServedRoot::with_flaws(
        vault.core.clone(),
        vault.catalog.clone(),
        Rc::new(fs_vault_service::fakes::FixedLife(30)),
        Rc::new(vault.clock.clone()),
        &fs_kernel_interfaces::vault::VaultSettings::standard(),
        Some(fs_vault_service::ProgramFile::new("module:test").unwrap()),
        vault.flaws,
    )
    .with_peer_guard(guard)
}

/// Whether the core answers `locked` to the management field.
async fn is_closed(vault: &common::Served) -> bool {
    let settings = fs_kernel_interfaces::vault::VaultSettings::standard();
    let manager = fs_kernel_interfaces::vault::AccessKinds::standard(&settings)
        .parse_spec("person-field", "fs-vaults", "vault-list")
        .unwrap();
    let id = fs_kernel_types::SecretId::new(fs_kernel_types::ObjectId([1; 16]));
    matches!(
        vault.core.meta(&manager, id).await,
        Err(fs_vault::VaultError::Refused(fs_vault::Refusal::Locked))
    )
}

fn lock_lines(vault: &common::Served) -> usize {
    vault
        .audit
        .lines
        .borrow()
        .iter()
        .filter(|l| l.action == Action::Lock)
        .count()
}

#[tokio::test]
async fn the_lock_is_audited_closes_the_vault_and_ends_the_process_after_the_answer() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let ended = Rc::new(Cell::new(0_u32));
            let seen = Rc::clone(&ended);
            fs_vault_service::end::replace_for_tests(Rc::new(move || seen.set(seen.get() + 1)));
            let vault = serve(&standard_world(), ServeFlaw::None);
            let root = root(&vault, Rc::new(Always));
            root.lock_audited().await.unwrap();
            assert_eq!(lock_lines(&vault), 1, "the lock writes its line");
            assert!(is_closed(&vault).await, "the vault is closed");
            assert_eq!(ended.get(), 0, "never before the answer had its time");
            tokio::time::sleep(fs_vault_service::end::GRACE + Duration::from_millis(300)).await;
            assert_eq!(ended.get(), 1, "the process ends");
        })
        .await;
}

#[tokio::test]
async fn a_strangers_lock_changes_nothing_and_ends_nothing() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let ended = Rc::new(Cell::new(0_u32));
            let seen = Rc::clone(&ended);
            fs_vault_service::end::replace_for_tests(Rc::new(move || seen.set(seen.get() + 1)));
            let vault = serve(&standard_world(), ServeFlaw::None);
            let root = root(&vault, Rc::new(Refusing));
            assert!(root.lock_audited().await.is_err());
            assert_eq!(lock_lines(&vault), 0);
            assert!(!is_closed(&vault).await);
            tokio::time::sleep(fs_vault_service::end::GRACE + Duration::from_millis(300)).await;
            assert_eq!(ended.get(), 0);
        })
        .await;
}

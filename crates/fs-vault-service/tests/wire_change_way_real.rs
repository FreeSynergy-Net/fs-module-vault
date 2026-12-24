//! The password change on the REAL socket, end to end (tag condition (a) of the vault): a person who proves presence asks `changeWay`, the core is
//! a record vault in a real file with the real way changer (`RotationWay`), the answer leaves, the process end is caught (never ended), and the NEW
//! password opens the replaced file while the old one does not.
//!
//! Pattern: Integration test over the real socket with a scripted person and a real vault file.

mod common;
#[path = "../../fs-vault/tests/common/rotation_ways.rs"]
mod ways;

use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::wire::{WireServer, introduce, private_dir, run, word_of_problem};
use fs_vault::open_record::open_record;
use fs_vault::{Create, NewPasswordRule, VaultCore};
use fs_vault_envelope::Proof;
use ways::{Types, WAIT, Way, vault};

static ENDED: AtomicUsize = AtomicUsize::new(0);

fn way() -> Arc<dyn fs_vault_envelope::Unsealer> {
    Arc::new(Way(Proof::Knowledge))
}

#[test]
fn the_password_change_over_the_wire_replaces_the_file_and_ends_the_process_once() {
    let dir = private_dir();
    // The vault file lives in a folder of its own: dropping the server removes the folder of the socket.
    let vault_dir = private_dir();
    let at = vault_dir.clone();
    let server = WireServer::start_with_core(
        dir,
        Box::new(move || {
            Box::pin(async move {
                // The end is caught on the service thread: the test process must not end.
                fs_vault_service::end::replace_for_tests(Rc::new(|| {
                    ENDED.fetch_add(1, Ordering::SeqCst);
                }));
                let opened = vault(&at).await;
                let changer = fs_vault::rotation_way::RotationWay::new(
                    opened.rotation_source(),
                    at.join("vault.db"),
                    (way(), way()),
                    Arc::new(Types::new("brand-new-pw")),
                    NewPasswordRule::at_least(8),
                    Duration::from_secs(5),
                );
                Rc::new(
                    VaultCore::open(opened, common::me(), fs_objects::v5::Clock::system())
                        .with_way_changer(Arc::new(changer)),
                )
            })
        }),
    );
    let got = run(async {
        let connection = server.connect().await;
        let access = introduce(
            &connection.client,
            "person-field",
            "fs-vaults",
            "vault-list",
        )
        .await
        .unwrap();
        let reply = access.change_way_request().send().promise.await.unwrap();
        let word = word_of_problem(reply.get().unwrap().get_problem().unwrap());
        // The process end comes AFTER the answer, once, after its grace.
        assert_eq!(ENDED.load(Ordering::SeqCst), 0, "never before the answer");
        tokio::time::sleep(fs_vault_service::end::GRACE + Duration::from_millis(600)).await;
        word
    });
    assert_eq!(got, None, "changeWay went through");
    assert_eq!(ENDED.load(Ordering::SeqCst), 1, "the end ran exactly once");
    drop(server);
    // The replaced file: the old password no longer opens it, the new one does.
    let reopen = |word: &'static str| {
        let at = vault_dir.clone();
        async move {
            open_record(
                &at.join("vault.db"),
                &Way(Proof::Knowledge),
                &Types::new(word),
                1,
                Create::Never,
                WAIT,
            )
            .await
        }
    };
    run(async {
        assert!(matches!(
            reopen("old-password").await,
            Err(fs_vault::OpenError::Unseal(_))
        ));
        let r = reopen("brand-new-pw").await;
        assert!(r.is_ok(), "{:?}", r.err());
    });
    let _ = std::fs::remove_dir_all(&vault_dir);
}

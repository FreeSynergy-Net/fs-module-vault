//! The expiry timer of the service: an unclaimed typed secret is dropped (and the audit line written) with no call coming in.
//!
//! Pattern: Integration test over a core in memory and the timer task.

mod common;

use std::rc::Rc;
use std::time::Duration;

use fs_kernel_interfaces::vault::{AccessKinds, VaultSettings};
use fs_objects::v5::Clock;
use fs_vault::testing::RecordingAudit;
use fs_vault::{Action, Kind, Label, NewEntry, PendingTarget, VaultCore};
use fs_vault_service::fakes::MemoryEntries;
use fs_vault_service::keep_inputs_fresh;

#[test]
fn the_timer_drops_a_waiting_secret_and_writes_the_line() {
    let audit = RecordingAudit::default();
    // The life is one millisecond here; the real service uses at most ten minutes.
    let core = Rc::new(
        VaultCore::new(
            Box::new(MemoryEntries::default()),
            Box::new(audit.clone()),
            common::me(),
            Clock::system(),
        )
        .with_pending_life(1),
    );
    let kinds = AccessKinds::standard(VaultSettings::standard());
    let typing = kinds
        .parse_spec("person-field", "fs-broadcast", "stream-key")
        .unwrap();
    let target = PendingTarget {
        door: kinds
            .parse_spec("runner", "fs-module-broadcast", "")
            .unwrap()
            .name()
            .unwrap()
            .clone(),
        command: "broadcast.start".to_owned(),
    };
    let new = NewEntry {
        kind: Kind::new("stream-key").unwrap(),
        label: Label::new("typed").unwrap(),
    };
    let seen = audit.clone();
    common::wire::run(async move {
        core.input_for(
            &typing,
            new,
            fs_kernel_types::Secret::new(b"typed".to_vec()),
            target,
        )
        .await
        .unwrap();
        tokio::task::spawn_local(keep_inputs_fresh(core.clone(), Duration::from_millis(5)));
        tokio::time::sleep(Duration::from_millis(80)).await;
        let dropped = seen
            .lines
            .borrow()
            .iter()
            .any(|l| l.action == Action::ExpireInput);
        assert!(dropped, "the timer did not drop the secret");
    });
}

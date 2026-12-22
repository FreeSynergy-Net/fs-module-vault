//! What the vault declares is what the service enforces from: one command for each `VaultAction`, each at least as strict as the service
//! (a person's work for people only, `Lease` for a module's seat), and a module that cannot declare all of them does not build.
//!
//! Pattern: Specification (the declaration against the table of the service, `VaultAction::ALL` and `is_person_work`).

use std::collections::BTreeSet;

use fs_kernel_interfaces::vault::VaultAction;
use fs_module_vault_read::{VaultModule, declaration, declaration_from};

const VERBS: &str = include_str!("../data/verbs.toml");

#[test]
fn every_action_of_the_service_is_declared_and_nothing_else() {
    let declared = declaration().expect("the declaration");
    let keys: BTreeSet<String> = declared.keys().map(str::to_owned).collect();
    let wanted: BTreeSet<String> = VaultAction::ALL
        .iter()
        .map(|a| format!("vault.{}", a.word()))
        .collect();
    assert_eq!(keys, wanted);
    assert_eq!(keys.len(), VaultAction::ALL.len());
}

#[test]
fn each_command_is_at_least_as_strict_as_the_service() {
    let declared = declaration().expect("the declaration");
    for action in VaultAction::ALL {
        let facts = declared
            .get(&format!("vault.{}", action.word()))
            .unwrap_or_else(|| panic!("`{}` is not declared", action.word()));
        if action.is_person_work() {
            assert!(
                facts.human_only && !facts.seat_only,
                "`{}` is a person's work: for people only",
                action.word()
            );
        } else {
            assert!(
                facts.seat_only && !facts.human_only,
                "`{}` is what a module's seat asks for: for a seat only",
                action.word()
            );
        }
    }
}

#[test]
fn a_command_without_an_activity_word_does_not_build() {
    // The mutant: the table of the service has an action that the data does not know.
    let without_lease: String = VERBS
        .lines()
        .filter(|l| !l.starts_with("lease "))
        .collect::<Vec<_>>()
        .join("\n");
    let refused = declaration_from(&without_lease).expect_err("a missing word is refused");
    assert!(refused.to_string().contains("lease"), "{refused}");
    // Only the one action: the rest of the data is fine on its own.
    assert!(declaration_from(VERBS).is_ok());
}

#[test]
fn a_word_that_is_no_action_of_the_service_is_refused() {
    // The mutant the other way: the data has a line the service has no action for (a typo of `cancel-rotate`).
    let with_stray = format!("{VERBS}\ncancel-rotat = \"Update\"\n");
    let refused = declaration_from(&with_stray).expect_err("a stray word is refused");
    assert!(refused.to_string().contains("cancel-rotat"), "{refused}");
}

#[test]
fn the_module_builds_from_the_shipped_data() {
    assert!(VaultModule::new().is_ok());
}

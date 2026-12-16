//! The rows of the rules kit must pass the real rules and catch every flawed copy.
//!
//! Pattern: Mutation test (a flaw per copy) – each mutant breaks ONE rule of the door and must turn at least one row red.

use fs_contract_types::CheckedName;
use fs_kernel_decision::{Decide, NeedKey, Needed, Pending, Ruling};
use fs_kernel_interfaces::vault::{Granted, VaultAction, VaultAsk, VaultDenied};
use fs_kernel_interfaces::vault_capnp::EntryState;
use fs_vault::DoorRules;
use fs_vault::rules_kit::failed_rows;

/// Which rule a copy breaks.
#[derive(Clone, Copy)]
enum Flaw {
    /// A door that grants because it has a NAME (who it is), without the person's yes.
    GrantsOnNameAlone,
    /// Consent that says yes when nothing was said.
    ConsentByDefault,
    /// A not-yet that names the entry kind (the asker learns what exists).
    NotYetNamesKind,
    /// The catalog's `runs_with` is not asked.
    IgnoresRunsWith,
    /// A runner may write its own consent.
    RunnerMayAllow,
    /// A door without a name and without power may read metadata.
    NoDoorMayList,
    /// The state of the entry is not looked at.
    IgnoresState,
}

struct Mutant(Flaw);

impl Decide<VaultAsk<'_>> for Mutant {
    type Yes = Granted;
    type No = VaultDenied;

    fn decide(&self, ask: &VaultAsk<'_>) -> Ruling<Granted, VaultDenied> {
        let yes = || Ruling::Yes(Granted::by_rules());
        let real = DoorRules.decide(ask);
        match (self.0, ask.action) {
            (Flaw::GrantsOnNameAlone, VaultAction::Lease) if ask.access.name().is_some() => yes(),
            (Flaw::ConsentByDefault, _) if matches!(real, Ruling::NotYet(_)) => yes(),
            (Flaw::NotYetNamesKind, _) if matches!(real, Ruling::NotYet(_)) => {
                let key =
                    NeedKey::parse(&format!("vault.consent.{}", ask.entry.kind)).expect("a key");
                Ruling::NotYet(Pending::missing(Needed::of(key)))
            }
            (Flaw::IgnoresRunsWith, VaultAction::Lease)
                if ask
                    .access
                    .name()
                    .is_some_and(|n| ask.entry.allowed.contains(n))
                    && ask.entry.state == EntryState::Active =>
            {
                yes()
            }
            (Flaw::RunnerMayAllow, VaultAction::Allow) if ask.access.key() == "runner" => yes(),
            (Flaw::NoDoorMayList, VaultAction::List | VaultAction::Meta)
                if ask.access.key() == "none" =>
            {
                yes()
            }
            (Flaw::IgnoresState, VaultAction::Lease)
                if ask
                    .access
                    .name()
                    .is_some_and(|n| ask.entry.allowed.contains(n))
                    && ask.access.runs_with().contains(&ask.entry.kind) =>
            {
                yes()
            }
            _ => real,
        }
    }
}

#[test]
fn the_real_rules_pass_every_row() {
    assert_eq!(failed_rows(&DoorRules), Vec::<&str>::new());
}

#[test]
fn every_flawed_copy_turns_a_row_red() {
    for flaw in [
        Flaw::GrantsOnNameAlone,
        Flaw::ConsentByDefault,
        Flaw::NotYetNamesKind,
        Flaw::IgnoresRunsWith,
        Flaw::RunnerMayAllow,
        Flaw::NoDoorMayList,
        Flaw::IgnoresState,
    ] {
        let failed = failed_rows(&Mutant(flaw));
        assert!(!failed.is_empty(), "a mutant got through: {}", flaw as u8);
    }
}

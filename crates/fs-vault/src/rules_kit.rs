//! The conformance rows every `VaultRules` of this vault must pass.
//!
//! Pattern: Conformance kit (Template Method over a rule set) – one function runs the rows and names the ones that failed; the
//! tests run it against the real [`crate::policy::DoorRules`] (all pass) and against flawed copies (each must fail a row).

use fs_kernel_decision::{Decide, Ruling};
use fs_kernel_interfaces::vault::{
    AccessKind, AccessKinds, EntryFacts, EntryKind, Granted, VaultAction, VaultAsk, VaultDenied,
    VaultSettings, consent_needed,
};
use fs_kernel_interfaces::vault_capnp::EntryState;
use fs_kernel_types::CheckedName;

type Verdict = Ruling<Granted, VaultDenied>;

fn kinds() -> AccessKinds {
    AccessKinds::standard(VaultSettings::standard())
}

fn api_key() -> EntryKind {
    EntryKind::parse("api-key").expect("a kind")
}

/// A runner whose catalog runs with `api-key`.
///
/// # Panics
/// `module` is no provider name (a bug of the caller, this is test support).
#[must_use]
pub fn runner(module: &str) -> AccessKind {
    kinds()
        .parse_spec("runner", module, "")
        .expect("a runner")
        .resolved(vec![api_key()])
}

/// The management field of the person.
///
/// # Panics
/// Never with the shipped settings.
#[must_use]
pub fn manager() -> AccessKind {
    kinds()
        .parse_spec("person-field", "fs-vaults", "secret")
        .expect("a field")
}

/// A form field of another package.
///
/// # Panics
/// Never.
#[must_use]
pub fn plain_field() -> AccessKind {
    kinds()
        .parse_spec("person-field", "fs-broadcast", "stream-key")
        .expect("a field")
}

fn facts(state: EntryState, allowed: &[&AccessKind]) -> EntryFacts {
    EntryFacts::new(
        api_key(),
        state,
        allowed.iter().filter_map(|d| d.name().cloned()).collect(),
    )
}

fn is_yes(v: &Verdict) -> bool {
    matches!(v, Ruling::Yes(_))
}

fn is_no(v: &Verdict) -> bool {
    matches!(v, Ruling::No(_))
}

/// Run every row; the names of the rows that failed (empty = conforms).
///
/// # Panics
/// Never with the shipped settings.
#[must_use]
pub fn failed_rows<R>(rules: &R) -> Vec<&'static str>
where
    R: for<'a> Decide<VaultAsk<'a>, Yes = Granted, No = VaultDenied>,
{
    let ask =
        |action, f: &EntryFacts, door: &AccessKind| rules.decide(&VaultAsk::new(action, f, door));
    let (run, other, field, boss, none) = (
        runner("fs-module-broadcast"),
        runner("fs-module-other"),
        plain_field(),
        manager(),
        AccessKind::none(),
    );
    let active = facts(EntryState::Active, &[&run]);
    let mut bad = Vec::new();
    let mut row = |name: &'static str, ok: bool| {
        if !ok {
            bad.push(name);
        }
    };
    row(
        "agreed runner is granted",
        is_yes(&ask(VaultAction::Lease, &active, &run)),
    );
    row(
        "a door the person has not agreed to gets not-yet and nothing else",
        ask(VaultAction::Lease, &active, &other) == Ruling::NotYet(consent_needed()),
    );
    row(
        "agreeing to one door agrees to no other",
        ask(
            VaultAction::Lease,
            &facts(EntryState::Active, &[&other]),
            &run,
        ) == Ruling::NotYet(consent_needed()),
    );
    let unresolved = kinds()
        .parse_spec("runner", "fs-module-broadcast", "")
        .expect("a runner");
    row(
        "a name alone grants nothing: the catalog must let the door run with the kind",
        is_no(&ask(
            VaultAction::Lease,
            &facts(EntryState::Active, &[&unresolved]),
            &unresolved,
        )),
    );
    for state in [
        EntryState::Disabled,
        EntryState::Rotating,
        EntryState::Forgotten,
    ] {
        row(
            "an entry that is not live is hidden even from an agreed door",
            is_no(&ask(VaultAction::Lease, &facts(state, &[&run]), &run)),
        );
    }
    row(
        "no door: every action is no",
        VaultAction::ALL
            .iter()
            .all(|a| is_no(&ask(*a, &active, &none))),
    );
    row(
        "a plain field never leases, manages or lists",
        [
            VaultAction::Lease,
            VaultAction::Meta,
            VaultAction::List,
            VaultAction::Allow,
            VaultAction::Generate,
        ]
        .iter()
        .all(|a| is_no(&ask(*a, &active, &field))),
    );
    row(
        "a runner may lease and claim a typed secret made for it, and nothing else: it cannot write its own consent",
        VaultAction::ALL
            .iter()
            .filter(|a| !matches!(**a, VaultAction::Lease | VaultAction::ClaimInput))
            .all(|a| is_no(&ask(*a, &active, &run))),
    );
    row(
        "the management field writes consent and reads metadata",
        is_yes(&ask(VaultAction::Allow, &active, &boss))
            && is_yes(&ask(VaultAction::Meta, &active, &boss)),
    );
    row(
        "the management field does not lease",
        is_no(&ask(
            VaultAction::Lease,
            &facts(EntryState::Active, &[&boss]),
            &boss,
        )),
    );
    bad
}

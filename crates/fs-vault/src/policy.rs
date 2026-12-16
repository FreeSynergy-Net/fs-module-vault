//! Who may do what: small rules on the decision standard, combined with `and`.
//!
//! Pattern: Specification on the decision standard – each rule says yes, or a refusal code, never a value; [`DoorRules`] is the
//! service-side `VaultRules` of the interface contract. A door never grants by who it is (no program, pid or path): only by what
//! its KIND may do, what the module's catalog lets it run with, and what the person agreed to.

use fs_kernel_decision::{Decide, Ruling};
use fs_kernel_interfaces::vault::{
    EntryFacts, Granted, VaultAction, VaultAsk, VaultDenied, VaultReason, consent_needed,
};
use fs_kernel_interfaces::vault_capnp::EntryState as WireState;
use fs_types::{BasicValue, PersonRef};

use crate::door::{AccessKind, entry_kind};
use crate::meta::EntryMeta;
use crate::refusal::Refusal;
use crate::state::EntryState;

/// Pattern: Specification – one rule over a case `C`; says yes or a refusal code, never a value.
pub trait Spec<C> {
    /// Yes, or the refusal.
    ///
    /// # Errors
    /// The [`Refusal`] of the rule.
    fn check(&self, c: &C) -> Result<(), Refusal>;
}

/// Several rules, all must say yes; the first refusal wins (in order).
pub struct All<'a, C>(pub Vec<&'a dyn Spec<C>>);

impl<C> Spec<C> for All<'_, C> {
    fn check(&self, c: &C) -> Result<(), Refusal> {
        self.0.iter().try_for_each(|s| s.check(c))
    }
}

/// The door's kind may do this action at all.
pub struct KindMay;
/// The module's catalog lets this door run with the kind of the entry (`runs_with`).
pub struct RunsWithKind;
/// The person agreed to this door for this entry; without it the answer is "not yet" and says nothing else.
pub struct PersonAgreed;
/// The entry is `Active` (hidden and absent are the same answer to a door).
pub struct EntryLive;

impl Spec<VaultAsk<'_>> for KindMay {
    fn check(&self, c: &VaultAsk<'_>) -> Result<(), Refusal> {
        if c.access.may(c.action) {
            Ok(())
        } else {
            Err(Refusal::NotAllowed)
        }
    }
}

impl Spec<VaultAsk<'_>> for RunsWithKind {
    fn check(&self, c: &VaultAsk<'_>) -> Result<(), Refusal> {
        if c.access.runs_with().contains(&c.entry.kind) {
            Ok(())
        } else {
            Err(Refusal::NotAllowed)
        }
    }
}

impl Spec<VaultAsk<'_>> for PersonAgreed {
    fn check(&self, c: &VaultAsk<'_>) -> Result<(), Refusal> {
        match c.access.name() {
            Some(n) if c.entry.allowed.contains(n) => Ok(()),
            _ => Err(Refusal::NotYet),
        }
    }
}

impl Spec<VaultAsk<'_>> for EntryLive {
    fn check(&self, c: &VaultAsk<'_>) -> Result<(), Refusal> {
        if c.entry.state == WireState::Active {
            Ok(())
        } else {
            Err(Refusal::NotAllowed)
        }
    }
}

/// Pattern: Specification on the decision standard – the service-side rules of the vault: action x entry facts x door kind x
/// stored consent. Pure, keeps no state, fails closed (only `granted()` opens). It changes nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct DoorRules;

impl DoorRules {
    /// The first refusal, or yes: the rules as a plain answer.
    ///
    /// # Errors
    /// The first [`Refusal`].
    pub fn check(ask: &VaultAsk<'_>) -> Result<(), Refusal> {
        match ask.action {
            VaultAction::Lease => {
                All(vec![&KindMay, &RunsWithKind, &PersonAgreed, &EntryLive]).check(ask)
            }
            VaultAction::ShowOnce => All(vec![&KindMay, &EntryLive]).check(ask),
            _ => KindMay.check(ask),
        }
    }
}

impl Decide<VaultAsk<'_>> for DoorRules {
    type Yes = Granted;
    type No = VaultDenied;

    fn decide(&self, ask: &VaultAsk<'_>) -> Ruling<Granted, VaultDenied> {
        match Self::check(ask) {
            Ok(()) => Ruling::Yes(Granted::by_rules()),
            Err(Refusal::NotYet) => Ruling::NotYet(consent_needed()),
            Err(Refusal::Locked) => Ruling::No(VaultDenied::because(VaultReason::Locked)),
            Err(_) => Ruling::No(VaultDenied::no_access()),
        }
    }
}

/// The facts of an entry the rules need: no label, no id. A kind the contract cannot name has no facts (it is refused).
#[must_use]
pub fn facts_of(meta: &EntryMeta) -> Option<EntryFacts> {
    let state = match meta.state {
        EntryState::Active => WireState::Active,
        EntryState::Disabled => WireState::Disabled,
        EntryState::Rotating => WireState::Rotating,
        EntryState::Forgotten => WireState::Forgotten,
    };
    Some(EntryFacts::new(
        entry_kind(meta.kind.as_str())?,
        state,
        meta.allowed.clone(),
    ))
}

/// The case of one action on one entry.
pub struct EntryCase<'a> {
    /// The door the call came through.
    pub door: &'a AccessKind,
    /// The entry.
    pub meta: &'a EntryMeta,
    /// "me".
    pub owner: &'a PersonRef,
}

/// The entry belongs to "me".
pub struct OwnerIsMe;

impl Spec<EntryCase<'_>> for OwnerIsMe {
    fn check(&self, c: &EntryCase<'_>) -> Result<(), Refusal> {
        if c.meta.owner.id.canonical() == c.owner.id.canonical() {
            Ok(())
        } else {
            Err(Refusal::NotOwner)
        }
    }
}

/// The door's answer for `action` on the entry of `c`: owner first, then the rules of the door.
///
/// # Errors
/// The first refusal; `NotYet` carries no label and no entry name.
pub fn rule_on(action: VaultAction, c: &EntryCase<'_>) -> Result<(), Refusal> {
    OwnerIsMe.check(c)?;
    let facts = facts_of(c.meta).ok_or(Refusal::NotAllowed)?;
    DoorRules::check(&VaultAsk::new(action, &facts, c.door))
}

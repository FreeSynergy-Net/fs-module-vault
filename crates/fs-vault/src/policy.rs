//! Who may do what: small rules, combined with `and`.
//!
//! Pattern: Specification – each rule says yes or a refusal code, never a value.

use fs_types::{BasicValue, PersonRef};

use crate::meta::{EntryMeta, ProgramId};
use crate::refusal::Refusal;

/// Pattern: Specification – one rule over a case `C`; says yes or a refusal code, never a value.
pub trait Spec<C> {
    /// Yes, or the refusal.
    ///
    /// # Errors
    /// The [`Refusal`] of the rule.
    fn check(&self, c: &C) -> Result<(), Refusal>;
}

/// The program behind a connection; `None` = not a program of the trusted path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The identity, when the system could name one.
    pub program: Option<ProgramId>,
}

impl Peer {
    /// A peer with a name.
    #[must_use]
    pub fn named(p: ProgramId) -> Self {
        Self { program: Some(p) }
    }
    /// A peer without identity (fail-closed: may only lock).
    #[must_use]
    pub fn unknown() -> Self {
        Self { program: None }
    }
}

/// The case of a lease or of a read of one entry.
pub struct LeaseCase<'a> {
    /// The caller.
    pub peer: &'a Peer,
    /// The entry.
    pub meta: &'a EntryMeta,
    /// "me".
    pub owner: &'a PersonRef,
}

/// The one door of the person: the forms host.
pub const PERSON_DOORS: [&str; 1] = ["program:fs-starter"];

/// The caller is a program of the trusted path.
pub struct KnownProgram;
/// The program is on the allowed list.
pub struct InAllowed;
/// The entry is `Active`.
pub struct StateActive;
/// The entry belongs to "me".
pub struct OwnerIsMe;
/// The caller is a person's door.
pub struct IsPersonDoor;

impl Spec<LeaseCase<'_>> for KnownProgram {
    fn check(&self, c: &LeaseCase<'_>) -> Result<(), Refusal> {
        c.peer
            .program
            .as_ref()
            .map(|_| ())
            .ok_or(Refusal::UnknownProgram)
    }
}

impl Spec<LeaseCase<'_>> for InAllowed {
    fn check(&self, c: &LeaseCase<'_>) -> Result<(), Refusal> {
        match &c.peer.program {
            Some(p) if c.meta.allowed.contains(p) => Ok(()),
            _ => Err(Refusal::NotAllowed),
        }
    }
}

impl Spec<LeaseCase<'_>> for StateActive {
    fn check(&self, c: &LeaseCase<'_>) -> Result<(), Refusal> {
        c.meta.state.not_active().map_or(Ok(()), Err)
    }
}

impl Spec<LeaseCase<'_>> for OwnerIsMe {
    fn check(&self, c: &LeaseCase<'_>) -> Result<(), Refusal> {
        if c.meta.owner.id.canonical() == c.owner.id.canonical() {
            Ok(())
        } else {
            Err(Refusal::NotOwner)
        }
    }
}

impl Spec<LeaseCase<'_>> for IsPersonDoor {
    fn check(&self, c: &LeaseCase<'_>) -> Result<(), Refusal> {
        match &c.peer.program {
            Some(p) if PERSON_DOORS.contains(&p.as_str()) => Ok(()),
            _ => Err(Refusal::NotPersonDoor),
        }
    }
}

/// Several rules, all must say yes; the first refusal wins (in order).
pub struct All<'a, C>(pub Vec<&'a dyn Spec<C>>);

impl<C> Spec<C> for All<'_, C> {
    fn check(&self, c: &C) -> Result<(), Refusal> {
        self.0.iter().try_for_each(|s| s.check(c))
    }
}

/// `lease` and `material`: known program, allowed, active, mine.
///
/// # Errors
/// The first refusal.
pub fn may_lease(c: &LeaseCase<'_>) -> Result<(), Refusal> {
    All(vec![&KnownProgram, &InAllowed, &StateActive, &OwnerIsMe]).check(c)
}

/// `input`, `generate`, `rotate`, `confirm`, `cancelRotate`, `disable`, `enable`, `forget`: known program and a door.
///
/// # Errors
/// The first refusal.
pub fn may_manage(c: &LeaseCase<'_>) -> Result<(), Refusal> {
    All(vec![&KnownProgram, &IsPersonDoor, &OwnerIsMe]).check(c)
}

/// `meta`, `list`: any known program, entry mine.
///
/// # Errors
/// The first refusal.
pub fn may_read(c: &LeaseCase<'_>) -> Result<(), Refusal> {
    All(vec![&KnownProgram, &OwnerIsMe]).check(c)
}

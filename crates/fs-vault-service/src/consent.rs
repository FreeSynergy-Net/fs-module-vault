//! A fresh proof of presence in front of every consent and every change (B1, user yes 21.12.2026).
//!
//! Pattern: Strategy ([`Consent`]: `FreshProof` asks the person, `NoManagement` is the Null Object for "no proof kind here, so the
//! action is absent") + Factory ([`Issuer`] makes the challenges; ids come from the service's own counter, the time from its own clock,
//! the connection from its own accept - never from a caller).
//!
//! The service asks the person itself (the proof kind is made with the service's own prompt); a proof a caller hands over does not exist.
//! Management needs a hardened process (`is_hardened`): otherwise the object is not made and every verb is refused.

use std::cell::Cell;
use std::rc::Rc;

use async_trait::async_trait;
use fs_kernel_interfaces::vault::{StampClock, VaultDenied};
use fs_types::SecretId;
use fs_vault::{
    AccessName, At, Challenge, ChallengeId, ConnectionId, Label, Ledger, PresenceProof, VaultCore,
    Verb, ask,
};

/// What a verb asks to confirm: the entry as the person knows it, and the door the sentence names.
#[derive(Clone, Debug)]
pub struct Wanted {
    /// The action.
    pub verb: Verb,
    /// The entry.
    pub entry: SecretId,
    /// Its label.
    pub label: Label,
    /// The door the sentence names (for `allow` the door that is given consent, else the door that asks).
    pub door: AccessName,
    /// The connection the verb came on.
    pub connection: ConnectionId,
}

/// Pattern: Strategy - the person confirms `wanted` NOW, or the verb is refused.
#[async_trait(?Send)]
pub trait Consent {
    /// `Ok` only when a fresh proof counted for exactly `wanted`.
    ///
    /// # Errors
    /// `not-yet` when the person did not prove presence (or the proof did not count); `no-access` when management is absent or the
    /// line could not be written.
    async fn require(&self, wanted: Wanted) -> Result<(), VaultDenied>;
}

/// Pattern: Null Object - there is no way to prove presence here (or the process is not hardened): management is ABSENT, never open.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoManagement;

#[async_trait(?Send)]
impl Consent for NoManagement {
    async fn require(&self, _: Wanted) -> Result<(), VaultDenied> {
        Err(VaultDenied::no_access())
    }
}

/// Why management is absent; a stable word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagementAbsent {
    /// The process can still be read by another process of the same user (`is_hardened()` is false).
    NotHardened,
}

impl ManagementAbsent {
    /// The stable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotHardened => "not-hardened",
        }
    }
}

/// Pattern: Factory - the challenges of one service; the numbers count up from the service's own counter.
#[derive(Debug, Default)]
pub struct Issuer {
    next: Cell<u64>,
}

impl Issuer {
    /// The challenge for `wanted`, asked at `now` (the service's clock).
    #[must_use]
    pub fn issue(&self, wanted: Wanted, now: At) -> Challenge {
        let number = self.next.get().wrapping_add(1);
        self.next.set(number);
        Challenge {
            id: ChallengeId::new(number),
            verb: wanted.verb,
            entry: wanted.entry,
            label: wanted.label,
            door: wanted.door,
            connection: wanted.connection,
            asked_at: now,
        }
    }
}

/// Pattern: Strategy - the person proves presence with one kind of proof for every verb; the ledger lets each proof count once.
pub struct FreshProof {
    core: Rc<VaultCore>,
    proof: Box<dyn PresenceProof>,
    ledger: Ledger,
    issuer: Issuer,
    clock: Rc<dyn StampClock>,
}

impl FreshProof {
    /// Management over `proof`; the life of a proof is `life_millis` (permit-profile data).
    ///
    /// # Errors
    /// [`ManagementAbsent`] when the process is not `hardened`.
    pub fn new(
        core: Rc<VaultCore>,
        proof: Box<dyn PresenceProof>,
        life_millis: i64,
        clock: Rc<dyn StampClock>,
        hardened: bool,
    ) -> Result<Self, ManagementAbsent> {
        if !hardened {
            return Err(ManagementAbsent::NotHardened);
        }
        Ok(Self {
            core,
            proof,
            ledger: Ledger::new(life_millis),
            issuer: Issuer::default(),
            clock,
        })
    }

    fn now(&self) -> At {
        At::from_millis(self.clock.now().millis())
    }
}

#[async_trait(?Send)]
impl Consent for FreshProof {
    async fn require(&self, wanted: Wanted) -> Result<(), VaultDenied> {
        let challenge = self.issuer.issue(wanted, self.now());
        // The prompt blocks until the person answers (a timeout is a card at P5b); the proof kind runs it on its own thread.
        let proved = ask(self.proof.as_ref(), &challenge);
        self.core
            .tell_proof(self.proof.kind(), &challenge, proved.is_some())
            .await
            .map_err(|_| VaultDenied::no_access())?;
        self.ledger
            .consume(&challenge, proved.as_ref(), self.now())
            .map_err(|_| VaultDenied::not_yet())
    }
}

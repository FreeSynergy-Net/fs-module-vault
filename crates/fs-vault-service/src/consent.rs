//! A fresh proof of presence in front of every consent and every change (B1, user yes 21.12.2026).
//!
//! Pattern: Strategy ([`Consent`]: `FreshProof` asks the person, `NoManagement` is the Null Object for "no proof kind here, so the
//! action is absent") + Factory ([`Issuer`] makes the challenges; ids come from the service's own counter, the time from its own clock,
//! the connection from its own accept - never from a caller).
//!
//! The service asks the person itself (the proof kind is made with the service's own prompt); a proof a caller hands over does not exist.
//! Management needs a hardened process (a [`Hardened`] value, made only by asking the system): otherwise the object is not made and
//! every verb is refused.
//!
//! The prompt never runs on the service's thread: it runs on its own thread, the handler awaits its answer, a wait limit ends the
//! waiting, only one prompt is open at a time, and a connection that is declined too often is not asked again.

use std::cell::Cell;
use std::time::Duration;

use crate::program_file::ProgramFile;
use async_trait::async_trait;
use fs_kernel_interfaces::vault::VaultDenied;
use fs_kernel_types::SecretId;
use fs_vault::{AccessName, At, Challenge, ChallengeId, ConnectionId, Label, Spent, Verb};

/// What a verb asks to confirm: the entry as the person knows it, and the door the sentence names.
#[derive(Clone, Debug)]
pub struct Wanted {
    /// The action.
    pub verb: Verb,
    /// The entry; `None` for an action on the vault itself (change the password).
    pub entry: Option<SecretId>,
    /// The kind of a NEW entry (a `generate` is bound to it); `None` for every other verb.
    pub kind: Option<fs_vault::Kind>,
    /// Its label.
    pub label: Label,
    /// The door the sentence names (for `allow` the door that is given consent, else the door that asks).
    pub door: AccessName,
    /// The connection the verb came on.
    pub connection: ConnectionId,
    /// The introduced door that asks (the decline limit counts per door, so a new connection does not start again).
    pub asker: AccessName,
    /// The program file behind the connection (the decline limit counts per program too, so another door name does not start again).
    pub peer: Option<ProgramFile>,
}

/// Pattern: Strategy - the person confirms `wanted` NOW, or the verb is refused.
#[async_trait(?Send)]
pub trait Consent {
    /// The [`Spent`] proof of exactly `wanted`, which the vault's own verb takes (and spends) to run.
    ///
    /// # Errors
    /// `not-yet` when the person did not prove presence (or the proof did not count); `no-access` when management is absent, a prompt
    /// is open already, the connection was declined too often, or the line could not be written.
    async fn require(&self, wanted: Wanted) -> Result<Spent, VaultDenied>;

    /// Whether management exists at all (`false` for the Null Object: every such verb is refused).
    fn present(&self) -> bool {
        true
    }
}

/// Pattern: Null Object - there is no way to prove presence here (or the process is not hardened): management is ABSENT, never open.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoManagement;

#[async_trait(?Send)]
impl Consent for NoManagement {
    async fn require(&self, _: Wanted) -> Result<Spent, VaultDenied> {
        Err(VaultDenied::no_access())
    }

    fn present(&self) -> bool {
        false
    }
}

/// Why management is absent; a stable word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagementAbsent {
    /// The process can still be read by another process of the same user (the system does not say it is not dumpable).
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
    /// The challenge for `wanted`, asked at `now` (the service's clock); the person has `within` to answer.
    #[must_use]
    pub fn issue(&self, wanted: Wanted, now: At, within: Duration) -> Challenge {
        let number = self.next.get().wrapping_add(1);
        self.next.set(number);
        Challenge {
            id: ChallengeId::new(number),
            verb: wanted.verb,
            entry: wanted.entry,
            kind: wanted.kind,
            label: wanted.label,
            door: wanted.door,
            asker: wanted.asker,
            connection: wanted.connection,
            asked_at: now,
            within,
        }
    }
}

pub use crate::consent_limits::{ConsentLimits, LimitsProblem};
pub use crate::fresh_proof::FreshProof;

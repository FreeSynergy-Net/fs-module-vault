//! What the person is asked to confirm: one action on one entry through one door on one connection.
//!
//! Pattern: Value Object (parse, don't validate) - a challenge is bound to the action it asks about, so a yes for one thing is never a
//! yes for another.

use fs_kernel_types::SecretId;

use crate::door::AccessName;
use crate::meta::{Kind, Label};

/// The actions that always need a fresh proof (a closed set: the floor of B1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verb {
    /// Give a door consent for an entry.
    Allow,
    /// Forget an entry.
    Forget,
    /// Rotate an entry.
    Rotate,
    /// Disable an entry.
    Disable,
    /// Enable an entry.
    Enable,
    /// Change the way the vault is opened.
    ChangeWay,
    /// Show a value once.
    ShowOnce,
    /// Make a key of a kind that is bound to one door.
    Generate,
}

impl Verb {
    /// Every verb (the words of the prompt must exist for each one).
    pub const ALL: [Self; 8] = [
        Self::Allow,
        Self::Forget,
        Self::Rotate,
        Self::Disable,
        Self::Enable,
        Self::ChangeWay,
        Self::ShowOnce,
        Self::Generate,
    ];

    /// The stable word (the key of its prompt text).
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Forget => "forget",
            Self::Rotate => "rotate",
            Self::Disable => "disable",
            Self::Enable => "enable",
            Self::ChangeWay => "change-way",
            Self::ShowOnce => "show-once",
            Self::Generate => "generate",
        }
    }
}

/// One connection to the service (made by the transport, never said by a client).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConnectionId(u64);

impl ConnectionId {
    /// The connection the transport measured (the service makes it from its own accept, never from anything a client sends).
    #[must_use]
    pub fn new(number: u64) -> Self {
        Self(number)
    }
}

/// A moment, in milliseconds since the epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct At(i64);

impl At {
    /// The moment the service's own clock read.
    #[must_use]
    pub fn from_millis(millis: i64) -> Self {
        Self(millis)
    }

    /// Milliseconds since the epoch.
    #[must_use]
    pub fn millis(self) -> i64 {
        self.0
    }
}

/// The number of one challenge: used once, never twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChallengeId(u64);

impl ChallengeId {
    /// The next number of the service's own counter (never taken from a caller).
    #[must_use]
    pub fn new(number: u64) -> Self {
        Self(number)
    }

    /// The number (the service's own count, at least 1 from the first challenge).
    #[must_use]
    pub fn number(self) -> u64 {
        self.0
    }
}

/// What is asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    /// This challenge.
    pub id: ChallengeId,
    /// The action.
    pub verb: Verb,
    /// The entry it is about; `None` for an action on the vault itself (change the password): such a proof never opens an entry verb.
    pub entry: Option<SecretId>,
    /// The kind of a NEW entry (for `generate` the proof is bound to it), else `None`.
    pub kind: Option<Kind>,
    /// The label of that entry, as the person knows it (shown in the prompt; the id above is what the ledger matches).
    pub label: Label,
    /// The door the sentence names (consent is for one door: a yes for door X is no yes for door Y; for `allow` it is the door that is
    /// given consent).
    pub door: AccessName,
    /// The introduced door that ASKS (for `allow` the sentence names it too, so the person sees who wants the consent given).
    pub asker: AccessName,
    /// The connection it was asked on.
    pub connection: ConnectionId,
    /// When it was asked.
    pub asked_at: At,
    /// How long the person has: the question closes by itself after this (data, from the consent limits).
    pub within: std::time::Duration,
}

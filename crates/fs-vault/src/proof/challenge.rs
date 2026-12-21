//! What the person is asked to confirm: one action on one entry through one door on one connection.
//!
//! Pattern: Value Object (parse, don't validate) - a challenge is bound to the action it asks about, so a yes for one thing is never a
//! yes for another.

use fs_types::SecretId;

use crate::door::AccessName;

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
}

/// What is asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    /// This challenge.
    pub id: ChallengeId,
    /// The action.
    pub verb: Verb,
    /// The entry it is about.
    pub entry: SecretId,
    /// The door that asks (consent is for one door: a yes for door X is no yes for door Y).
    pub door: AccessName,
    /// The connection it was asked on.
    pub connection: ConnectionId,
    /// When it was asked.
    pub asked_at: At,
}

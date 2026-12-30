//! Pattern: Value Object – what the door word `git-credential` is asked ([`CredentialAsk`], from [`PeerName`]), what it answers
//! ([`HelperAnswer`]) and its ONE refusal ([`CredentialRefused`]); and why `issue` said no ([`IssueRefused`]).
//!
//! # Guarantees
//! 1. [`CredentialRefused`] has no field: whatever failed, the answer is equal.
//! 2. The password of a [`HelperAnswer`] is a wiping `Secret`; its `Debug` shows no token; the `Debug` of a [`CredentialAsk`] shows
//!    no ticket.

use std::fmt;

use fs_vault_envelope::Secret;

/// Who asks, as the door names it (the peer the door measured at its socket; never told by the helper).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PeerName(String);

impl PeerName {
    /// The peer `name`.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What the credential helper of a git run asks: its ticket text and git's request (`protocol`, `host`, `path`).
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialAsk {
    /// The ticket text the git run carries (empty when it has none).
    pub ticket: String,
    /// git's `protocol`.
    pub protocol: String,
    /// git's `host`.
    pub host: String,
    /// git's `path`, in the form `<owner>/<name>.git`.
    pub path: String,
}

impl fmt::Debug for CredentialAsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialAsk")
            .field("ticket", &"..")
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("path", &self.path)
            .finish()
    }
}

/// The answer of the door word: git's `username` and `password` (the token).
#[derive(Debug)]
pub struct HelperAnswer {
    /// The user name of the data (`x-access-token`).
    pub username: String,
    /// The token, wiped on drop.
    pub password: Secret<String>,
}

/// The one refusal of the door word: the same value for every reason (no ticket, an unknown, ended or expired ticket, its uses
/// spent, another protocol, host or repository, an owner not allowed, no token, the peer's bound, a failed audit record).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialRefused;

impl fmt::Display for CredentialRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("credential-refused")
    }
}

impl std::error::Error for CredentialRefused {}

/// Why no ticket was issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueRefused {
    /// Not a repository shape of the host.
    BadRepository,
    /// The owner is not on the list of the data.
    OwnerNotAllowed,
    /// As many tickets are alive as the data allows.
    TooManyTickets,
    /// The OS random source failed.
    NoRandomness,
}

impl fmt::Display for IssueRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadRepository => "bad-repository",
            Self::OwnerNotAllowed => "owner-not-allowed",
            Self::TooManyTickets => "too-many-tickets",
            Self::NoRandomness => "no-randomness",
        })
    }
}

impl std::error::Error for IssueRefused {}

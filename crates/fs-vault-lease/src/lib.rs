//! Git credential tickets of the vault: a network git run gets a TICKET, and only the ticket, never the token.
//!
//! Pattern: Facade – [`Lease`] issues a [`Ticket`] for one repository (`issue`), ends it (`end`, the kind's word `ticket-end`) and
//! answers the door word `git-credential` (`credential`) with the token of a sealed entry ([`TokenSource`]) when the ticket, the
//! protocol, the host and the repository path all fit, within the ticket's uses and life and the peer's bound.
//!
//! # Guarantees
//! 1. A ticket is 128 random bits (OS randomness) as 22 letters, digits, `_` and `-`; it is no GitHub secret and its `Debug` is
//!    redacted.
//! 2. A ticket is bound to `https`, the one host of the data and ONE repository `<owner>/<name>` of an allowed owner; it is good for at
//!    most `uses` answers and `seconds` after its issue, ended or not.
//! 3. Every refusal is the SAME answer ([`CredentialRefused`]): no oracle for which part failed.
//! 4. Every answer spends one use and writes one audit record (ticket id, repository, host, time, use count); the token is in no
//!    record, refusal or `Debug`, and an answer whose record cannot be written is refused.
//! 5. At most `per_peer_per_minute` asks per peer, answered or refused.
//! 6. The limits are data (`data/lease-limits.toml`); the tickets and the bound live in memory (a restart ends every ticket).

#![deny(missing_docs)]

mod answer;
mod lease;
mod limits;
mod ports;
mod repo;
mod ticket;

pub use answer::{CredentialAsk, CredentialRefused, HelperAnswer, IssueRefused, PeerName};
pub use lease::Lease;
pub use limits::{LeaseLimits, LimitsProblem};
pub use ports::{AuditRefused, LeaseAudit, LeaseRecord, TokenSource};
pub use repo::RepoRef;
pub use ticket::{Ticket, TicketId};

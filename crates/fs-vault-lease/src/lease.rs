//! Pattern: Facade – [`Lease`], the tickets of the network git runs: `issue` for one repository, `end` (the kind's word
//! `ticket-end`), and the door word `git-credential` (`credential`), which spends one use and answers the token.
//!
//! # Guarantees
//! 1. Order of `credential`: the peer's bound first (every ask takes a place, answered or not), then the ticket, its life and uses,
//!    `https`, the host, the exact path of its repository, the owner list; then the token, the use is spent, the record written.
//! 2. Every refusal is [`CredentialRefused`]; a refused ask spends no use.
//! 3. A ticket ends at its last use, at `end`, or when its life is over, whichever comes first; an expired ticket is removed at
//!    the next call.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use fs_vault_envelope::{Clock, WindowBound};

use crate::{
    CredentialAsk, CredentialRefused, HelperAnswer, IssueRefused, LeaseAudit, LeaseLimits,
    LeaseRecord, PeerName, RepoRef, Ticket, TicketId, TokenSource,
};

/// The only protocol a ticket is good for.
const PROTOCOL: &str = "https";
/// The window of the peer's bound, in seconds.
const MINUTE: u64 = 60;

struct Held {
    id: TicketId,
    repo: RepoRef,
    /// The peer the ticket was issued to: the run's measured peer; no other peer may spend or end it.
    peer: PeerName,
    expires: u64,
    spent: u32,
}

/// The tickets of the vault.
pub struct Lease {
    limits: LeaseLimits,
    clock: Arc<dyn Clock>,
    tokens: Arc<dyn TokenSource>,
    audit: Arc<dyn LeaseAudit>,
    tickets: Mutex<HashMap<Ticket, Held>>,
    issued: AtomicU64,
    peers: WindowBound,
}

impl Lease {
    /// The tickets under `limits`, with the vault's `clock`, the sealed `tokens` and the `audit`.
    #[must_use]
    pub fn new(
        limits: LeaseLimits,
        clock: Arc<dyn Clock>,
        tokens: Arc<dyn TokenSource>,
        audit: Arc<dyn LeaseAudit>,
    ) -> Self {
        Self {
            limits,
            clock,
            tokens,
            audit,
            tickets: Mutex::new(HashMap::new()),
            issued: AtomicU64::new(0),
            peers: WindowBound::new(MINUTE),
        }
    }

    fn held(&self) -> std::sync::MutexGuard<'_, HashMap<Ticket, Held>> {
        let mut tickets = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now();
        tickets.retain(|_, held| now < held.expires);
        tickets
    }

    /// A new ticket for the repository `name` of `owner`, for one network git run, BOUND to `peer` (the peer the door measured for
    /// that run): the text of the ticket sits in the environment of the run and is readable by other processes of the same user, so
    /// any other peer that offers it is refused (and may not end it).
    ///
    /// # Errors
    /// [`IssueRefused`]: not a repository shape, an owner not on the list, too many live tickets, no randomness.
    pub fn issue(&self, owner: &str, name: &str, peer: &PeerName) -> Result<Ticket, IssueRefused> {
        let repo = RepoRef::new(owner, name).ok_or(IssueRefused::BadRepository)?;
        if !self
            .limits
            .owners
            .iter()
            .any(|allowed| allowed == repo.owner())
        {
            return Err(IssueRefused::OwnerNotAllowed);
        }
        let mut tickets = self.held();
        if tickets.len() >= usize::try_from(self.limits.live_tickets).unwrap_or(usize::MAX) {
            return Err(IssueRefused::TooManyTickets);
        }
        let ticket = Ticket::fresh().ok_or(IssueRefused::NoRandomness)?;
        let held = Held {
            id: TicketId(self.issued.fetch_add(1, Ordering::SeqCst) + 1),
            repo,
            peer: peer.clone(),
            expires: self.clock.now().saturating_add(self.limits.seconds),
            spent: 0,
        };
        tickets.insert(ticket.clone(), held);
        Ok(ticket)
    }

    /// The word `ticket-end`: the ticket of `text` is ended when `peer` is the one it was issued to (nothing happens for an unknown
    /// one or another peer's).
    pub fn end(&self, text: &str, peer: &PeerName) {
        self.held()
            .retain(|ticket, held| !(same_text(ticket.as_text(), text) && held.peer == *peer));
    }

    /// The door word `git-credential`: the token for the ask of `peer`, when the ticket fits; one use is spent.
    ///
    /// # Errors
    /// [`CredentialRefused`], the same value for every reason.
    pub fn credential(
        &self,
        peer: &PeerName,
        ask: &CredentialAsk,
    ) -> Result<HelperAnswer, CredentialRefused> {
        let now = self.clock.now();
        if !self
            .peers
            .take(peer.as_str(), self.limits.per_peer_per_minute, now)
        {
            return Err(CredentialRefused);
        }
        let mut tickets = self.held();
        // Every held ticket is compared, in constant time per ticket, so the time says nothing about a near match.
        let (ticket, held) = tickets
            .iter_mut()
            .fold(None, |found, entry| {
                let same = same_text(entry.0.as_text(), &ask.ticket);
                found.or(same.then_some(entry))
            })
            .ok_or(CredentialRefused)?;
        let fits = held.peer == *peer
            && held.spent < self.limits.uses
            && ask.protocol == PROTOCOL
            && ask.host == self.limits.host
            && held.repo.is_path(&ask.path)
            && self.limits.owners.iter().any(|o| o == held.repo.owner());
        if !fits {
            return Err(CredentialRefused);
        }
        let password = self.tokens.token(&held.repo).ok_or(CredentialRefused)?;
        held.spent += 1;
        let record = LeaseRecord {
            ticket: held.id,
            repo: held.repo.to_string(),
            host: self.limits.host.clone(),
            at: now,
            use_count: held.spent,
        };
        if held.spent >= self.limits.uses {
            let spent = ticket.clone();
            tickets.remove(&spent);
        }
        drop(tickets);
        self.audit.record(&record).map_err(|_| CredentialRefused)?;
        Ok(HelperAnswer {
            username: self.limits.username.clone(),
            password,
        })
    }
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease")
            .field("host", &self.limits.host)
            .finish_non_exhaustive()
    }
}

/// Whether two texts are equal, looking at every byte of the longer one whatever the first difference is.
fn same_text(held: &str, asked: &str) -> bool {
    let (a, b) = (held.as_bytes(), asked.as_bytes());
    let mut diff = u8::from(a.len() != b.len());
    for at in 0..a.len().max(b.len()) {
        diff |= a.get(at).copied().unwrap_or(0) ^ b.get(at).copied().unwrap_or(1);
    }
    diff == 0
}

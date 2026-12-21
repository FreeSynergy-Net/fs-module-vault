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

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use fs_kernel_interfaces::vault::{StampClock, VaultDenied};
use fs_types::SecretId;
use fs_vault::{
    AccessName, At, Challenge, ChallengeId, ConnectionId, Label, Ledger, PresenceProof, Proved,
    Spent, VaultCore, Verb, ask,
};

use crate::harden::Hardened;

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
    /// The [`Spent`] proof of exactly `wanted`, which the vault's own verb takes (and spends) to run.
    ///
    /// # Errors
    /// `not-yet` when the person did not prove presence (or the proof did not count); `no-access` when management is absent, a prompt
    /// is open already, the connection was declined too often, or the line could not be written.
    async fn require(&self, wanted: Wanted) -> Result<Spent, VaultDenied>;
}

/// Pattern: Null Object - there is no way to prove presence here (or the process is not hardened): management is ABSENT, never open.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoManagement;

#[async_trait(?Send)]
impl Consent for NoManagement {
    async fn require(&self, _: Wanted) -> Result<Spent, VaultDenied> {
        Err(VaultDenied::no_access())
    }
}

/// The numbers of the consent: data of the permit profile, with these defaults until the profile store hands them in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsentLimits {
    /// How long a proof may be used after the question was asked (it must be longer than `wait`).
    pub life_millis: i64,
    /// How long the service waits for the person; then the proof is refused.
    pub wait: Duration,
    /// How many refused or timed-out proofs one connection may have; then it is not asked again.
    pub max_declines: u32,
}

impl ConsentLimits {
    /// The default numbers.
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            life_millis: 120_000,
            wait: Duration::from_secs(60),
            max_declines: 3,
        }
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

/// What came back from the prompt thread.
enum Outcome {
    Answered(Option<Proved>),
    TimedOut,
}

/// Pattern: Strategy - the person proves presence with one kind of proof for every verb; the ledger lets each proof count once.
pub struct FreshProof {
    core: Rc<VaultCore>,
    proof: Arc<dyn PresenceProof>,
    ledger: Ledger,
    issuer: Issuer,
    clock: Rc<dyn StampClock>,
    limits: ConsentLimits,
    /// A prompt is open (set while its thread runs, even after the wait ended).
    busy: Arc<AtomicBool>,
    declines: RefCell<HashMap<ConnectionId, u32>>,
}

impl FreshProof {
    /// Management over `proof`. The [`Hardened`] value is the process's own proof that it cannot be read by another process of the
    /// same user: without it there is no management.
    #[must_use]
    pub fn new(
        core: Rc<VaultCore>,
        proof: Arc<dyn PresenceProof>,
        limits: ConsentLimits,
        clock: Rc<dyn StampClock>,
        _hardened: Hardened,
    ) -> Self {
        Self {
            core,
            proof,
            ledger: Ledger::new(limits.life_millis),
            issuer: Issuer::default(),
            clock,
            limits,
            busy: Arc::new(AtomicBool::new(false)),
            declines: RefCell::new(HashMap::new()),
        }
    }

    /// Management over `proof` in THIS process: the system is asked whether it is hardened.
    ///
    /// # Errors
    /// [`ManagementAbsent::NotHardened`].
    pub fn in_this_process(
        core: Rc<VaultCore>,
        proof: Arc<dyn PresenceProof>,
        limits: ConsentLimits,
        clock: Rc<dyn StampClock>,
    ) -> Result<Self, ManagementAbsent> {
        let hardened = Hardened::observe().ok_or(ManagementAbsent::NotHardened)?;
        Ok(Self::new(core, proof, limits, clock, hardened))
    }

    fn now(&self) -> At {
        At::from_millis(self.clock.now().millis())
    }

    fn declined_too_often(&self, connection: ConnectionId) -> bool {
        self.declines
            .borrow()
            .get(&connection)
            .is_some_and(|n| *n >= self.limits.max_declines)
    }

    fn declined(&self, connection: ConnectionId) {
        let mut all = self.declines.borrow_mut();
        let n = all.entry(connection).or_insert(0);
        *n = n.saturating_add(1);
    }

    /// Ask the person on a thread of its own and wait for the answer or for the end of the wait; never blocks the caller's thread.
    async fn prompt(&self, challenge: &Challenge) -> Outcome {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let timer_tx = tx.clone();
        let wait = self.limits.wait;
        let timer = std::thread::spawn(move || {
            std::thread::park_timeout(wait);
            let _ = timer_tx.send(Outcome::TimedOut);
        });
        let (proof, asked, busy) = (self.proof.clone(), challenge.clone(), self.busy.clone());
        std::thread::spawn(move || {
            let answer = ask(proof.as_ref(), &asked);
            busy.store(false, Ordering::SeqCst);
            let _ = tx.send(Outcome::Answered(answer));
            timer.thread().unpark();
        });
        rx.recv().await.unwrap_or(Outcome::TimedOut)
    }
}

#[async_trait(?Send)]
impl Consent for FreshProof {
    async fn require(&self, wanted: Wanted) -> Result<Spent, VaultDenied> {
        let connection = wanted.connection;
        if self.declined_too_often(connection) {
            return Err(VaultDenied::no_access());
        }
        // One prompt at a time: a second question while one is open is refused, never queued (no pile of prompts in front of the person).
        if self.busy.swap(true, Ordering::SeqCst) {
            return Err(VaultDenied::no_access());
        }
        let challenge = self.issuer.issue(wanted, self.now());
        let outcome = self.prompt(&challenge).await;
        let proved = match outcome {
            Outcome::Answered(proved) => proved,
            Outcome::TimedOut => None,
        };
        let told = self
            .core
            .tell_proof(self.proof.kind(), &challenge, proved.is_some())
            .await;
        if proved.is_none() {
            self.declined(connection);
        }
        told.map_err(|_| VaultDenied::no_access())?;
        self.ledger
            .consume(&challenge, proved.as_ref(), self.now())
            .map_err(|_| VaultDenied::not_yet())
    }
}

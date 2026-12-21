//! The consent that asks a person: `FreshProof` and the numbers it works with.
//!
//! Pattern: Strategy ([`Consent`] over a [`PresenceProof`]) + Value Object ([`ConsentLimits`], parse, don't validate). See `consent.rs`
//! for the trait, the Null Object and the Issuer.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use fs_kernel_interfaces::vault::{StampClock, VaultDenied};
use fs_vault::{AccessName, At, Challenge, Ledger, PresenceProof, Proved, Spent, VaultCore, ask};

use crate::consent::{Consent, Issuer, ManagementAbsent, Wanted};
use crate::harden::Hardened;
use crate::program_file::ProgramFile;

/// The numbers of the consent: data of the permit profile, with these defaults until the profile store hands them in (card).
///
/// Pattern: Value Object (parse, don't validate) - only [`ConsentLimits::new`] makes one, and it refuses numbers that cannot work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsentLimits {
    life_millis: i64,
    wait: Duration,
    grace: Duration,
    max_declines: u32,
    cooldown: Duration,
}

/// Why a set of consent numbers was refused; a stable word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitsProblem {
    /// A proof must live longer than the whole wait (`wait` plus `grace`), or no proof could ever count.
    LifeNotAfterWait,
    /// A wait of nothing is no question.
    NoWait,
    /// The wait is longer than the floor allows (a prompt may not stay open for ever).
    WaitTooLong,
    /// More declines than the floor allows (the limit would be no limit).
    TooManyDeclines,
    /// A cool-down shorter than the floor allows (the limit would be no limit).
    CooldownTooShort,
    /// The text is no TOML or a number is missing or malformed.
    BadData,
}

/// Security floors in code: stricter yes, weaker never.
const WAIT_CEILING: Duration = Duration::from_secs(300);
const DECLINES_CEILING: u32 = 10;
const COOLDOWN_FLOOR: Duration = Duration::from_secs(30);

/// The shipped default numbers (`data/consent-limits.toml`).
pub const LIMITS_SOURCE: &str = include_str!("../data/consent-limits.toml");

impl ConsentLimits {
    /// The numbers: the prompt closes itself after `wait`; the service stops waiting `grace` later; a proof lives `life_millis` from the
    /// moment the question was asked; a door that was declined `max_declines` times is not asked again for `cooldown`.
    ///
    /// # Errors
    /// [`LimitsProblem`].
    pub fn new(
        life_millis: i64,
        wait: Duration,
        grace: Duration,
        max_declines: u32,
        cooldown: Duration,
    ) -> Result<Self, LimitsProblem> {
        if wait.is_zero() {
            return Err(LimitsProblem::NoWait);
        }
        if wait > WAIT_CEILING {
            return Err(LimitsProblem::WaitTooLong);
        }
        if max_declines > DECLINES_CEILING {
            return Err(LimitsProblem::TooManyDeclines);
        }
        if cooldown < COOLDOWN_FLOOR {
            return Err(LimitsProblem::CooldownTooShort);
        }
        let total = wait.saturating_add(grace);
        if i128::from(life_millis) <= i128::try_from(total.as_millis()).unwrap_or(i128::MAX) {
            return Err(LimitsProblem::LifeNotAfterWait);
        }
        Ok(Self {
            life_millis,
            wait,
            grace,
            max_declines,
            cooldown,
        })
    }

    /// The numbers a TOML text names (the shipped default, or the text of a permit profile).
    ///
    /// # Errors
    /// [`LimitsProblem`].
    pub fn parse(text: &str) -> Result<Self, LimitsProblem> {
        let table: toml::Table = text.parse().map_err(|_| LimitsProblem::BadData)?;
        let number = |key: &str| {
            table
                .get(key)
                .and_then(toml::Value::as_integer)
                .and_then(|n| u64::try_from(n).ok())
                .ok_or(LimitsProblem::BadData)
        };
        Self::new(
            i64::try_from(number("life-seconds")?.saturating_mul(1_000))
                .map_err(|_| LimitsProblem::BadData)?,
            Duration::from_secs(number("wait-seconds")?),
            Duration::from_secs(number("grace-seconds")?),
            u32::try_from(number("max-declines")?).map_err(|_| LimitsProblem::BadData)?,
            Duration::from_secs(number("cooldown-seconds")?),
        )
    }

    /// The shipped default (`data/consent-limits.toml`).
    ///
    /// # Panics
    /// Never: the shipped file is checked by a test.
    #[must_use]
    pub fn standard() -> Self {
        Self::parse(LIMITS_SOURCE).expect("the shipped consent limits are well formed")
    }
}

/// What came back from the prompt thread.
enum Outcome {
    Answered(Option<Proved>),
    TimedOut,
}

/// The number of the prompt that is open (0 = none). Whoever ends a prompt releases only ITS number, so a late thread of an old prompt
/// can never free the place of a newer one.
#[derive(Debug, Default)]
struct OpenPrompt(AtomicU64);

impl OpenPrompt {
    /// Take the place for prompt `number` (>= 1); false when another prompt is open.
    fn take(&self, number: u64) -> bool {
        self.0
            .compare_exchange(0, number, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Free the place if it is still held by prompt `number`.
    fn release(&self, number: u64) {
        let _ = self
            .0
            .compare_exchange(number, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
}

/// Frees the place of its prompt when the prompt thread ends, also when it panics (management does not stay dead until a restart).
struct Release {
    open: Arc<OpenPrompt>,
    number: u64,
}

impl Drop for Release {
    fn drop(&mut self) {
        self.open.release(self.number);
    }
}

/// Whom the decline limit counts: a door, and the program file behind the connection (either one reaching the limit stops the asking).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Who {
    Door(AccessName),
    Program(ProgramFile),
}

/// How often one of them was declined, and when last.
#[derive(Clone, Copy, Debug)]
struct Declines {
    count: u32,
    last: At,
}

/// Pattern: Strategy - the person proves presence with one kind of proof for every verb; the ledger lets each proof count once.
pub struct FreshProof {
    core: Rc<VaultCore>,
    proof: Arc<dyn PresenceProof>,
    ledger: Ledger,
    issuer: Issuer,
    clock: Rc<dyn StampClock>,
    limits: ConsentLimits,
    open: Arc<OpenPrompt>,
    declines: RefCell<HashMap<Who, Declines>>,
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
            open: Arc::new(OpenPrompt::default()),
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

    /// Has this door, or the program behind it, been declined too often lately? After the cool-down it starts again.
    fn declined_too_often(&self, who: &[Who]) -> bool {
        who.iter().any(|w| self.over_limit(w))
    }

    fn over_limit(&self, who: &Who) -> bool {
        let mut all = self.declines.borrow_mut();
        let Some(d) = all.get(who).copied() else {
            return false;
        };
        let cooled = self.now().millis().saturating_sub(d.last.millis())
            >= i64::try_from(self.limits.cooldown.as_millis()).unwrap_or(i64::MAX);
        if cooled {
            all.remove(who);
            return false;
        }
        d.count >= self.limits.max_declines
    }

    fn declined(&self, who: &[Who]) {
        let now = self.now();
        let mut all = self.declines.borrow_mut();
        for w in who {
            let d = all.entry(w.clone()).or_insert(Declines {
                count: 0,
                last: now,
            });
            d.count = d.count.saturating_add(1);
            d.last = now;
        }
    }

    /// Ask the person on a thread of its own and wait for the answer or for the end of the wait; never blocks the caller's thread.
    /// The prompt closes itself after `wait` (the proof kind is told so in the challenge); the service stops waiting `grace` later, so a
    /// prompt that does not close cannot hold the service: its answer is dropped and its place is freed.
    async fn prompt(&self, challenge: &Challenge, number: u64) -> Outcome {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let timer_tx = tx.clone();
        let deadline = Instant::now() + self.limits.wait.saturating_add(self.limits.grace);
        let done = Arc::new(AtomicBool::new(false));
        let timer_done = done.clone();
        let timer = std::thread::spawn(move || {
            // Park again after a wake that came too early (a park may wake for no reason), but not once the prompt has answered.
            loop {
                if timer_done.load(Ordering::SeqCst) {
                    return;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                std::thread::park_timeout(left);
            }
            let _ = timer_tx.send(Outcome::TimedOut);
        });
        let (proof, asked) = (self.proof.clone(), challenge.clone());
        let release = Release {
            open: self.open.clone(),
            number,
        };
        std::thread::spawn(move || {
            let _release = release;
            let answer = ask(proof.as_ref(), &asked);
            let _ = tx.send(Outcome::Answered(answer));
            done.store(true, Ordering::SeqCst);
            timer.thread().unpark();
        });
        let outcome = rx.recv().await.unwrap_or(Outcome::TimedOut);
        if matches!(outcome, Outcome::TimedOut) {
            // The place is free again at the end of the wait, even when the prompt thread is still stuck.
            self.open.release(number);
        }
        outcome
    }
}

#[async_trait(?Send)]
impl Consent for FreshProof {
    async fn require(&self, wanted: Wanted) -> Result<Spent, VaultDenied> {
        let who: Vec<Who> = std::iter::once(Who::Door(wanted.asker.clone()))
            .chain(wanted.peer.clone().map(Who::Program))
            .collect();
        if self.declined_too_often(&who) {
            return Err(VaultDenied::no_access());
        }
        let challenge = self.issuer.issue(wanted, self.now(), self.limits.wait);
        // One prompt at a time: a second question while one is open is refused, never queued (no pile of prompts in front of the person).
        if !self.open.take(challenge.id.number()) {
            return Err(VaultDenied::no_access());
        }
        let outcome = self.prompt(&challenge, challenge.id.number()).await;
        let proved = match outcome {
            Outcome::Answered(proved) => proved,
            Outcome::TimedOut => None,
        };
        let told = self
            .core
            .tell_proof(self.proof.kind(), &challenge, proved.is_some())
            .await;
        if proved.is_none() {
            self.declined(&who);
        }
        told.map_err(|_| VaultDenied::no_access())?;
        self.ledger
            .consume(&challenge, proved.as_ref(), self.now())
            .map_err(|_| VaultDenied::not_yet())
    }
}

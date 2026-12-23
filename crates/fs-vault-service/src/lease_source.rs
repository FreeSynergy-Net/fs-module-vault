//! The inside of a lease the service hands out: ONE use, a short life, and the end of the access that made it.
//!
//! Pattern: Strategy (the [`LeaseSource`] inner object of the contract's `Lease`, RAII: `material` takes `self`, so a second use
//! does not compile). Deviation: the life is judged here, on the service's own clock, never on a time the caller sends. The
//! value is read through the core AGAIN (a `disable`, `forget` or `lock` in between gives nothing).

use std::cell::Cell;
use std::rc::Rc;

use async_trait::async_trait;
use fs_kernel_interfaces::vault::{LeaseSource, StampClock, VaultDenied, VaultReason};
use fs_kernel_types::Secret as WireSecret;
use fs_vault::{Lease, VaultCore};

use crate::bridge;
use crate::flaw::{Flaws, ServeFlaw};
use crate::peer_watch::{PeerGuard, after_the_wait};

/// Pattern: Value Object - the moment a lease ends (milliseconds on the clock of the service).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndsAt(i64);

impl EndsAt {
    /// `life` milliseconds after `now`.
    #[must_use]
    pub fn after(now: i64, life: i64) -> Self {
        Self(now.saturating_add(life))
    }
}

/// Pattern: Strategy - the one use of one lease. It holds the core's lease (who, which entry, why), never a value.
pub struct OneUse {
    core: Rc<VaultCore>,
    lease: Lease,
    ends: EndsAt,
    clock: Rc<dyn StampClock>,
    /// Set when the access that made this lease is dropped: its leases end with it.
    access_closed: Rc<Cell<bool>>,
    flaws: Flaws,
    /// The look at the peer of the connection: the value leaves in a LATER call, so the peer must still be the one that leased it.
    guard: Rc<dyn PeerGuard>,
}

impl OneUse {
    /// The one use of `lease`.
    #[must_use]
    pub fn new(
        core: Rc<VaultCore>,
        lease: Lease,
        ends: EndsAt,
        clock: Rc<dyn StampClock>,
        access_closed: Rc<Cell<bool>>,
        flaws: Flaws,
        guard: Rc<dyn PeerGuard>,
    ) -> Self {
        Self {
            core,
            lease,
            ends,
            clock,
            access_closed,
            flaws,
            guard,
        }
    }

    fn over(&self) -> bool {
        let closed = self.access_closed.get() && !self.flaws.has(ServeFlaw::LeaseSurvivesAccess);
        let late =
            self.clock.now().millis() >= self.ends.0 && !self.flaws.has(ServeFlaw::LifeIgnored);
        closed || late
    }
}

#[async_trait(?Send)]
impl LeaseSource for OneUse {
    async fn material(self: Box<Self>) -> Result<WireSecret<Vec<u8>>, VaultDenied> {
        if self.over() {
            return Err(VaultDenied::because(VaultReason::LeaseUsed));
        }
        // An image that was replaced after the lease (an `exec` keeps the socket and the capability) gets nothing: the stranger's answer, the core is not asked.
        after_the_wait(&*self.guard)?;
        let value = self
            .core
            .material(&self.lease)
            .await
            .map_err(|e| bridge::denied(&e))?;
        // The core's turn can be long (consent can take minutes): the life AND the peer are looked at again AFTER it (review C4.3, K3); the
        // value is dropped (wiped) unseen.
        if self.over() {
            return Err(VaultDenied::because(VaultReason::LeaseUsed));
        }
        after_the_wait(&*self.guard)?;
        Ok(bridge::secret_out(&value))
    }

    fn release(&mut self) {
        // An unused lease that is dropped ends here: the source is dropped with it, nothing is kept and nothing is left to use.
    }
}

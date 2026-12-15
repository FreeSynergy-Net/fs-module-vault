//! The unseal profile: which way is active, how hard the passphrase is stretched, whether and how long a lock lives.
//!
//! Pattern: Value Object (parse, don't validate) – the raw numbers and words come from the settings profile at the
//! edge ([`RawProfile`]) and become checked objects once; code reads them and has no level enum with branches.
//! Security floors stay in code: the work factor has a lower and an upper bound no profile may pass.

use crate::profile_values::{ProfileRefusal, SessionLife, UnsealerKey, WorkFactor};
use fs_vault_envelope::{Proof, Unsealer};

/// The profile as it arrives at the edge: plain values from the settings profile store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawProfile {
    /// Key of the active unsealer.
    pub unsealer: String,
    /// Whether the profile allows the capability "lock" at all (it is still never offered under a way that proves nothing).
    pub lock_allowed: bool,
    /// Life of an unlocked session, seconds.
    pub session_secs: u64,
    /// `log2(N)` of scrypt.
    pub scrypt_log_n: u8,
}

impl Default for RawProfile {
    /// The shipped default, as data a profile may replace: the passphrase way, lock offered, 15 minutes, `N = 2^18`
    /// (about one second on a current machine, the age default target).
    fn default() -> Self {
        Self {
            unsealer: "passphrase".to_owned(),
            lock_allowed: true,
            session_secs: 900,
            scrypt_log_n: 18,
        }
    }
}

/// The checked profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsealProfile {
    unsealer: UnsealerKey,
    lock_allowed: bool,
    session: SessionLife,
    work: WorkFactor,
}

impl UnsealProfile {
    /// Parses the raw values once.
    ///
    /// # Errors
    /// [`ProfileRefusal`].
    pub fn parse(raw: &RawProfile) -> Result<Self, ProfileRefusal> {
        Ok(Self {
            unsealer: UnsealerKey::new(&raw.unsealer)?,
            lock_allowed: raw.lock_allowed,
            session: SessionLife::from_secs(raw.session_secs)?,
            work: WorkFactor::new(raw.scrypt_log_n)?,
        })
    }

    /// The active way.
    #[must_use]
    pub fn unsealer(&self) -> &UnsealerKey {
        &self.unsealer
    }

    /// The work factor for sealing.
    #[must_use]
    pub fn work(&self) -> WorkFactor {
        self.work
    }

    /// What the profile lets `way` offer: the capability "lock" needs the profile's yes AND a way that proves
    /// something. A lock on a way that proves nothing is a word, not a lock.
    #[must_use]
    pub fn offer(&self, way: &dyn Unsealer) -> Offer {
        let lock = (self.lock_allowed && way.proves() > Proof::Nothing).then_some(self.session);
        Offer { lock }
    }
}

/// What may be offered to the person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer {
    lock: Option<SessionLife>,
}

impl Offer {
    /// Whether the capability "lock" is offered.
    #[must_use]
    pub fn lock_offered(&self) -> bool {
        self.lock.is_some()
    }

    /// How long an unlocked session lives; `None` when no lock is offered.
    #[must_use]
    pub fn session(&self) -> Option<SessionLife> {
        self.lock
    }
}

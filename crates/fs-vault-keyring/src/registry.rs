//! `Unsealers`: the registry of ways to open the vault's identity; the profile picks the active one.
//!
//! Pattern: Registry – key to object behind `Unsealer` (more than one way exists and more are planned: a security key, a TPM); the
//! active way is looked up by the profile's key, never chosen by an if-chain.

use crate::account::KeyAccount;
use crate::keyring::OsKeyring;
use crate::passphrase::PassphraseUnsealer;
use crate::profile::{Offer, UnsealProfile};
use crate::ring_unsealer::OsKeyringUnsealer;
use fs_vault_envelope::{UnsealRefusal, Unsealer};

/// The registry of unsealers.
#[derive(Default)]
pub struct Unsealers {
    ways: Vec<Box<dyn Unsealer>>,
}

impl std::fmt::Debug for Unsealers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.ways.iter().map(|way| way.key()))
            .finish()
    }
}

/// A way with this key is already in the registry: a key names exactly one way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

impl Unsealers {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The two ways of today: passphrase (work factor of `profile`) and the OS keyring of `account`.
    ///
    /// # Errors
    /// [`Refused`] when a key is taken (cannot happen on an empty registry).
    pub fn standard(
        profile: &UnsealProfile,
        ring: OsKeyring,
        account: &KeyAccount,
    ) -> Result<Self, Refused> {
        let mut all = Self::new();
        all.register(Box::new(PassphraseUnsealer::new(profile.work())))?;
        // An account that already names the identity's service gets no keyring way (fail closed), never one that shares an entry.
        if let Some(way) = OsKeyringUnsealer::new(ring, account) {
            all.register(Box::new(way))?;
        }
        Ok(all)
    }

    /// Adds a way under its own key (a key in use is refused, never replaced).
    ///
    /// # Errors
    /// [`Refused`].
    pub fn register(&mut self, way: Box<dyn Unsealer>) -> Result<&mut Self, Refused> {
        if self.ways.iter().any(|known| known.key() == way.key()) {
            return Err(Refused);
        }
        self.ways.push(way);
        Ok(self)
    }

    /// The way under `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&dyn Unsealer> {
        self.ways
            .iter()
            .map(AsRef::as_ref)
            .find(|way| way.key() == key)
    }

    /// All ways in key order.
    pub fn iter(&self) -> impl Iterator<Item = &dyn Unsealer> {
        self.ways.iter().map(AsRef::as_ref)
    }

    /// The way the profile names.
    ///
    /// # Errors
    /// [`UnsealRefusal::UnknownWay`].
    pub fn active(&self, profile: &UnsealProfile) -> Result<&dyn Unsealer, UnsealRefusal> {
        self.get(profile.unsealer().as_str())
            .ok_or(UnsealRefusal::UnknownWay)
    }

    /// What the active way may offer under the profile (the capability "lock").
    ///
    /// # Errors
    /// [`UnsealRefusal::UnknownWay`].
    pub fn offer(&self, profile: &UnsealProfile) -> Result<Offer, UnsealRefusal> {
        Ok(profile.offer(self.active(profile)?))
    }
}

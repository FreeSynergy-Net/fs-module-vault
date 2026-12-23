//! One root per connection: the factory fs-rpc calls for every new connection with the caller the SYSTEM measured.
//!
//! Pattern: Factory per connection (`PerConnection`) + Parameter Object (`Wiring`: what every connection shares). A connection
//! never shares its root with another, so the one `introduce` of a connection cannot be spent or borrowed by a second one. The
//! caller is read from the system (`SO_PEERCRED`), never from anything the client sends.

use std::rc::Rc;

use capnp::capability::Client;
use capnp_rpc::new_client;
use fs_kernel_interfaces::vault::{StampClock, VaultSettings};
use fs_kernel_interfaces::vault_capnp::vault;
use fs_kernel_types::PersonRef;
use fs_rpc::{Caller, PerConnection};
use fs_vault::{ConnectionId, VaultCore};

use super::root::WireRoot;
use super::stamp::ServiceStamp;
use crate::catalog::CatalogLook;
use crate::consent::Consent;
use crate::flaw::Flaws;
use crate::hygiene::HygieneSource;
use crate::life::PermitLife;
use crate::peer_watch::PeerWatch;
use crate::root::ServedRoot;

/// Pattern: Parameter Object - what every connection of one vault shares.
#[derive(Clone)]
pub struct Wiring {
    /// The one core of the vault.
    pub core: Rc<VaultCore>,
    /// The vault's own look into the installed catalogs.
    pub catalog: Rc<dyn CatalogLook>,
    /// The life of a lease.
    pub life: Rc<dyn PermitLife>,
    /// The clock of the service.
    pub clock: Rc<dyn StampClock>,
    /// The person the stamp of a connection names (the vault's own person, as the contract knows it).
    pub person: PersonRef,
    /// How the program file behind a connection is looked at (once per connection, K2).
    pub hygiene: Rc<dyn HygieneSource>,
    /// The switch of the flaws (empty in a service build).
    pub flaws: Flaws,
    /// What confirms a consent or a change with a fresh proof (`NoManagement` = those verbs are absent).
    pub consent: Rc<dyn Consent>,
    /// How the peer of a connection is looked at again before a call that releases or changes material (taken at the accept; `ProcPeers` in a service build).
    pub peers: Rc<dyn PeerWatch>,
}

/// Pattern: Factory - the root of each new connection.
pub struct Connections {
    wiring: Wiring,
    /// The service's own count of accepted connections (the number a challenge is bound to).
    accepted: u64,
}

/// Drop the typed secrets nobody claimed in time, every `every`, for as long as it is polled (a task of the service's `LocalSet`).
pub async fn keep_inputs_fresh(core: Rc<fs_vault::VaultCore>, every: std::time::Duration) {
    let mut tick = tokio::time::interval(every);
    loop {
        tick.tick().await;
        // The word only, never the error's text (it can carry engine text; review C4.2).
        if core.expire_inputs().await.is_err() {
            eprintln!("fs-vault-service: expiry of typed secrets failed");
        }
    }
}

impl Connections {
    /// Drop the typed secrets nobody claimed in time, every `every`, even when no call comes (they are zeroized when dropped; every call
    /// also does it first). Must run on the service's `LocalSet`.
    pub fn spawn_input_expiry(&self, every: std::time::Duration) {
        tokio::task::spawn_local(keep_inputs_fresh(Rc::clone(&self.wiring.core), every));
    }

    /// The factory over `wiring`.
    #[must_use]
    pub fn new(wiring: Wiring) -> Self {
        Self {
            wiring,
            accepted: 0,
        }
    }
}

impl Connections {
    /// Whether management (consent and changes) exists in this service; `false` = those verbs are refused.
    #[must_use]
    pub fn has_management(&self) -> bool {
        self.wiring.consent.present()
    }
}

impl PerConnection for Connections {
    fn bootstrap(&mut self, caller: &Caller) -> Client {
        self.accepted = self.accepted.wrapping_add(1);
        let w = &self.wiring;
        // One image for both looks: the snapshot first, then hygiene, then the guard again (`watched_peer`).
        let (seen, guard) = crate::peer_watch::watched_peer(&*w.hygiene, &*w.peers, caller);
        let root = ServedRoot::with_flaws(
            w.core.clone(),
            w.catalog.clone(),
            w.life.clone(),
            w.clock.clone(),
            VaultSettings::standard(),
            seen,
            w.flaws,
        )
        .with_consent(w.consent.clone(), ConnectionId::new(self.accepted))
        .with_peer_guard(guard);
        let stamp = ServiceStamp::of_connection(
            caller.id(),
            caller.name(),
            w.person.clone(),
            w.clock.as_ref(),
        );
        let served = WireRoot::new(Rc::new(root), Rc::new(stamp), w.flaws);
        let client: vault::Client = new_client(served);
        client.client
    }
}

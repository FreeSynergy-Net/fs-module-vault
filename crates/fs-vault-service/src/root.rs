//! The root of ONE connection: `introduce`, once, and `lock`. Nothing else.
//!
//! Pattern: Proxy (the root of one connection) + Capability factory. The spec text is parsed ONCE at the edge ([`SpecEdge`]) into
//! an `AccessKind` (unknown kind = `AccessKind::none()`, never a panic); the vault resolves the facts ITSELF from its own catalog
//! read ([`CatalogLook`], VA-M5) and never believes what the caller put into the access. A value method on the root does not
//! exist: the old root methods answer `no-access` on the wire (`vault.capnp`), and in Rust the root has no such method.
//!
//! HONEST LIMIT (CUT D8, R1): the vault believes the introduction exactly as far as D8 says. The host-only parts (a `Stamped`,
//! in person) are answered by the host Decorator before a call crosses the socket; none is invented here.

use std::cell::Cell;
use std::rc::Rc;

use async_trait::async_trait;
use fs_kernel_interfaces::vault::{
    AccessKind, AccessKinds, StampClock, VaultAccess, VaultDenied, VaultRoot, VaultSettings,
};
use fs_vault::{ConnectionId, Refusal, VaultCore};

use crate::catalog::CatalogLook;
use crate::consent::{Consent, NoManagement};
use crate::flaw::{Flaws, ServeFlaw};
use crate::hygiene::screen_seen;
use crate::life::PermitLife;
use crate::program_file::ProgramFile;
use crate::served_base::ServedAccess;
use crate::shared::Shared;

/// Pattern: Parameter Object - the spec of an introduction as the wire carries it (text at the outer edge, parsed once).
#[derive(Clone, Copy, Debug)]
pub struct WireSpec<'a> {
    /// `person-field` or `runner`.
    pub kind: &'a str,
    /// The package (or the module of a runner).
    pub package: &'a str,
    /// The field of a person field; empty for a runner.
    pub part: &'a str,
}

/// Pattern: Adapter (the edge) - turns a spec text into an access kind ONCE; whatever is not clearly a registered kind is the
/// Null Object.
pub struct SpecEdge {
    kinds: AccessKinds,
}

impl SpecEdge {
    /// The edge over the standard kinds.
    #[must_use]
    pub fn standard(settings: &VaultSettings) -> Self {
        Self {
            kinds: AccessKinds::standard(settings),
        }
    }

    /// The access of a spec, or no access at all.
    #[must_use]
    pub fn parse(&self, spec: &WireSpec<'_>) -> AccessKind {
        self.kinds
            .parse_spec(spec.kind, spec.package, spec.part)
            .unwrap_or_else(|_| AccessKind::none())
    }
}

/// Pattern: Proxy (the root of one connection).
pub struct ServedRoot {
    shared: Shared,
    catalog: Rc<dyn CatalogLook>,
    edge: SpecEdge,
    /// What hygiene saw of the program file on the other end, looked at ONCE when the connection came (K2); `None` = a stranger.
    seen: Option<ProgramFile>,
    /// The one door of this connection is spent as soon as `introduce` is called, whatever it answers.
    spent: Cell<bool>,
}

impl ServedRoot {
    /// A new connection over the vault; `seen` is what hygiene saw of the peer's program file (`None` = a stranger, refused).
    #[must_use]
    pub fn new(
        core: Rc<VaultCore>,
        catalog: Rc<dyn CatalogLook>,
        life: Rc<dyn PermitLife>,
        clock: Rc<dyn StampClock>,
        settings: &VaultSettings,
        seen: Option<ProgramFile>,
    ) -> Self {
        Self::with_flaws(core, catalog, life, clock, settings, seen, Flaws::default())
    }

    /// The same with the switch of the flaws (tests).
    #[must_use]
    pub fn with_flaws(
        core: Rc<VaultCore>,
        catalog: Rc<dyn CatalogLook>,
        life: Rc<dyn PermitLife>,
        clock: Rc<dyn StampClock>,
        settings: &VaultSettings,
        seen: Option<ProgramFile>,
        flaws: Flaws,
    ) -> Self {
        Self {
            shared: Shared {
                core,
                life,
                clock,
                flaws,
                consent: Rc::new(NoManagement),
                connection: ConnectionId::new(0),
                peer: seen.clone(),
                catalog: catalog.clone(),
                edge: Rc::new(SpecEdge::standard(settings)),
                // Fail closed: a root nobody gave a guard refuses every releasing call (the connection factory gives the real one).
                peer_guard: Rc::new(crate::peer_watch::Refusing),
            },
            catalog,
            edge: SpecEdge::standard(settings),
            seen,
            spent: Cell::new(false),
        }
    }

    /// The same root where a consent or a change is confirmed by `consent`, on the connection the transport numbered `connection`.
    #[must_use]
    pub fn with_consent(mut self, consent: Rc<dyn Consent>, connection: ConnectionId) -> Self {
        self.shared.consent = consent;
        self.shared.connection = connection;
        self
    }

    /// The same root where `guard` looks at the peer of this connection before every call that releases or changes material (and at `introduce`).
    #[must_use]
    pub fn with_peer_guard(mut self, guard: Rc<dyn crate::peer_watch::PeerGuard>) -> Self {
        self.shared.peer_guard = guard;
        self
    }

    /// What the wire calls: parse the spec once, then introduce.
    ///
    /// # Errors
    /// `no-access`: unknown kind, package or part, or a second introduce. `locked`.
    pub async fn introduce_spec(
        &self,
        spec: &WireSpec<'_>,
    ) -> Result<Rc<dyn VaultAccess>, VaultDenied> {
        self.introduce(self.edge.parse(spec)).await
    }

    /// The access the vault resolved from ITS catalog, or why not.
    fn resolve(&self, access: AccessKind) -> Result<AccessKind, Refusal> {
        let flaws = self.shared.flaws;
        match self.catalog.declared(&access) {
            Some(declared) if flaws.has(ServeFlaw::CallerRunsWithKept) => {
                let _ = declared;
                Ok(access)
            }
            Some(declared) => Ok(access.resolved(declared.into_kinds())),
            None if flaws.has(ServeFlaw::UnknownBecomesAccess) => Ok(access),
            None => Err(Refusal::NotAllowed),
        }
    }
}

#[async_trait(?Send)]
impl VaultRoot for ServedRoot {
    async fn introduce(&self, access: AccessKind) -> Result<Rc<dyn VaultAccess>, VaultDenied> {
        let again =
            self.spent.replace(true) && !self.shared.flaws.has(ServeFlaw::SecondIntroduceAllowed);
        let resolved = if again {
            Err(Refusal::NotAllowed)
        } else {
            // The peer is the process and the program that connected: an image replaced after the accept (exec) is a stranger (sticky).
            let found = if self.shared.peer_guard.unchanged() {
                self.resolve(access.clone())
            } else {
                Err(Refusal::NotAllowed)
            };
            if self.shared.flaws.has(ServeFlaw::HygieneSkipped) {
                found
            } else {
                // K2: a stranger program file is refused early; a clean one changes nothing (hygiene never grants).
                screen_seen(&self.seen, found.as_ref().map(|_| ()).map_err(|r| *r)).and(found)
            }
        };
        let noted = resolved.as_ref().map(|_| ()).map_err(|r| *r);
        // The line is written for the access the caller NAMED (its door name), granted or refused.
        self.shared
            .core
            .note_introduce(&access, noted)
            .await
            .map_err(|e| crate::bridge::denied(&e))?;
        let resolved = resolved.map_err(|_| VaultDenied::no_access())?;
        Ok(Rc::new(ServedAccess::new(self.shared.clone(), resolved)))
    }

    fn lock(&self) {
        self.shared.core.lock_now();
    }
}

impl ServedRoot {
    /// The lock of the wire (review V-M2): only the process and program that connected may ask (a stranger's lock is refused, like every
    /// call), the line is written (door-name column empty: the lock is asked before any introduction), the vault is closed whatever the
    /// line did, and the process ends a moment after the answer left (the contract: lock ends it; that is also the only real wipe of the
    /// key, of the secrets still waiting for a typed value and of the engine's key text).
    ///
    /// # Errors
    /// `no-access` for a stranger; the word of the audit failure (the vault is closed and the process ends all the same).
    pub async fn lock_audited(&self) -> Result<(), VaultDenied> {
        if !self.shared.peer_guard.unchanged() {
            return Err(VaultDenied::no_access());
        }
        let audited = self.shared.core.lock(&AccessKind::none()).await;
        self.shared.core.lock_now();
        crate::end::soon();
        audited.map_err(|e| crate::bridge::denied(&e))
    }
}

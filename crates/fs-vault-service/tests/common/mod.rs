#![allow(dead_code)]
//! The vault service over a world of the conformance kit: a real core over a repository in memory, a catalog that knows the
//! world, a life of a fixed number of seconds and a clock moved by hand.
//!
//! Pattern: Abstract Factory (`ServiceFixture` is the `VaultFixture` of the service under test).

use std::rc::Rc;
use std::sync::Arc;

use fs_kernel_interfaces::vault::conformance::{OpenVault, VaultFixture, VaultWorld};
use fs_kernel_interfaces::vault::{VaultRoot, VaultSettings};
use fs_kernel_types::CheckedName;
use fs_kernel_types::{BasicValue, PersonArt, PersonRef, Reference, Secret, SecretId, Utc};
use fs_objects::v5::Clock;
use fs_vault::testing::RecordingAudit;
use fs_vault::{
    ConnectionId, DoorRules, EntryMeta, EntryRepository, EntryState, Kind, Label, VaultCore,
};
use fs_vault_service::fakes::{FakeCatalog, FixedLife, HandClock, MemoryEntries, ScriptedProof};
use fs_vault_service::{
    ConsentLimits, Flaws, FreshProof, Hardened, ProgramFile, ServeFlaw, ServedRoot,
};

pub const START: i64 = 1_800_000_000_000;
pub const LIFE_SECONDS: u64 = 30;

pub fn me() -> PersonRef {
    PersonRef {
        id: Reference::parse("urn:uuid:0190aaaa-0000-7000-8000-000000000001").unwrap(),
        art: PersonArt::Person,
        abzug: None,
    }
}

/// One vault: what a test reaches into.
pub struct Served {
    pub core: Rc<VaultCore>,
    pub audit: RecordingAudit,
    pub clock: HandClock,
    pub catalog: Rc<FakeCatalog>,
    pub flaws: Flaws,
}

impl Served {
    /// A new connection root to this vault.
    pub fn connection(&self) -> Rc<ServedRoot> {
        self.connection_watched(Rc::new(fs_vault_service::peer_watch::Always))
    }

    /// A new connection root whose peer is looked at by `guard` (the re-look before every call that releases or changes material).
    pub fn connection_watched(
        &self,
        guard: Rc<dyn fs_vault_service::peer_watch::PeerGuard>,
    ) -> Rc<ServedRoot> {
        // The kit tests the access contract, not consent: here the person always proves presence (the proof itself is tested in
        // wire_serve.rs and in the keyring crate).
        let consent = FreshProof::new(
            self.core.clone(),
            Arc::new(ScriptedProof(true)),
            ConsentLimits::standard(),
            Rc::new(self.clock.clone()),
            Hardened::for_tests(),
        );
        Rc::new(
            ServedRoot::with_flaws(
                self.core.clone(),
                self.catalog.clone(),
                Rc::new(FixedLife(LIFE_SECONDS)),
                Rc::new(self.clock.clone()),
                VaultSettings::standard(),
                Some(ProgramFile::new("module:broadcast").unwrap()),
                self.flaws,
            )
            .with_consent(Rc::new(consent), ConnectionId::new(1))
            .with_peer_guard(guard),
        )
    }
}

fn wire_state(state: fs_kernel_interfaces::vault_capnp::EntryState) -> EntryState {
    use fs_kernel_interfaces::vault_capnp::EntryState as W;
    match state {
        W::Active => EntryState::Active,
        W::Disabled => EntryState::Disabled,
        W::Rotating => EntryState::Rotating,
        W::Forgotten => EntryState::Forgotten,
    }
}

/// The vault over `world`.
pub fn serve(world: &VaultWorld, flaw: ServeFlaw) -> Served {
    let repo = MemoryEntries::default();
    for e in &world.entries {
        let meta = EntryMeta {
            id: SecretId::new(fs_kernel_types::ObjectId(e.id.object_id().0)),
            kind: Kind::new(e.kind.as_str()).unwrap(),
            label: Label::new("a world entry").unwrap(),
            owner: me(),
            allowed: e.allowed.clone(),
            state: wire_state(e.state),
            created: Utc::from_millis(START),
            rotated: None,
            shown: false,
            props: fs_vault::kind_rules::KindProps::default(),
        };
        futures::executor::block_on(repo.insert(&meta, Secret::new(world.canary.clone()))).unwrap();
    }
    let audit = RecordingAudit::default();
    let core = Rc::new(VaultCore::new(
        Box::new(repo),
        Box::new(audit.clone()),
        me(),
        Clock::system(),
    ));
    let runners = world
        .runners
        .iter()
        .map(|(p, kinds)| (p.as_str().to_owned(), kinds.clone()))
        .collect();
    let fields = world
        .fields
        .iter()
        .map(|(p, f)| (p.as_str().to_owned(), f.clone()))
        .collect();
    let clock = HandClock::default();
    clock.0.store(START, std::sync::atomic::Ordering::SeqCst);
    Served {
        core,
        audit,
        clock,
        catalog: Rc::new(FakeCatalog::new(runners, fields)),
        flaws: Flaws::with(flaw),
    }
}

/// The service as a fixture of the kit, with one flaw (or none).
pub struct ServiceFixture(pub ServeFlaw);

impl VaultFixture for ServiceFixture {
    fn open(&self, world: &VaultWorld) -> OpenVault {
        let vault = Rc::new(serve(world, self.0));
        let first: Rc<dyn VaultRoot> = vault.connection();
        let for_life = vault.clone();
        let for_new = vault;
        OpenVault {
            root: first,
            rules: Box::new(DoorRules),
            end_lease_life: Box::new(move || for_life.clock.advance(3_600_000)),
            new_connection: Box::new(move || {
                let root: Rc<dyn VaultRoot> = for_new.connection();
                root
            }),
        }
    }
}

pub mod wire;
pub mod wire_calls;

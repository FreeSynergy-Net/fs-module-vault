//! Starting the service: where the vault file is, and how the connection factory is made from an opened vault.
//!
//! Pattern: Factory (`open_connections` makes the per-connection factory of one opened vault) + Value Object (`VaultFile`: a place
//! that knows whether it is the default one). Nothing is read from the system here: the unseal way, the key source, the way to
//! ask the person and the person are handed in, so the binary composes them and the tests use fakes.
//!
//! Security (advisor 2, 21.12.2026): the location of the vault file is a human-only setting. A file that is missing at a place
//! that is NOT the default is REFUSED with its reason; a new vault is never made silently there, or a program of the same OS
//! user could move the vault and make the person type secrets into an empty one.

use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use fs_kernel_interfaces::vault::SystemClock;
use fs_objects::v5::Clock;
use fs_types::PersonRef;
use fs_vault::start_lock::DEFAULT_WAIT;
use fs_vault::{
    ChallengeWords, ChangeRefusal, Create, KeyAccount, NoPasswordProof, OpenError, Opened,
    PassphraseProof, RootKeySource, VaultCore, WayChanger, open_within,
};
use fs_vault_envelope::{Ask, Unsealer};

use crate::catalog::CatalogLook;
use crate::consent::{Consent, ConsentLimits, ManagementAbsent, NoManagement};
use crate::flaw::Flaws;
use crate::fresh_proof::FreshProof;
use crate::hygiene::SystemHygiene;
use crate::life::DataLife;
use crate::prompt_gate::{GatedAsk, GatedChange, OpenPrompt};
use crate::wire::{Connections, Wiring};

/// Where the vault file is.
///
/// Pattern: Value Object (parse, don't validate) - the default place (a new vault may be made there) or a chosen one (it must exist).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultFile {
    path: PathBuf,
    is_default: bool,
}

impl VaultFile {
    /// The default place: a new vault may be made here.
    #[must_use]
    pub fn standard(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            is_default: true,
        }
    }

    /// A place a person chose: the file must exist already.
    #[must_use]
    pub fn chosen(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            is_default: false,
        }
    }

    /// The path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether a missing file here is made new.
    #[must_use]
    pub fn may_create(&self) -> bool {
        self.is_default
    }
}

/// What a running service is composed of beside the vault file: management (consent and changes) and the look into what the packages declare.
///
/// Pattern: Parameter Object.
pub struct Composition {
    /// Management, or `None` (every consent and change verb is refused).
    pub management: Option<ManagementKit>,
    /// The vault's own look into what the installed packages declare (no facts refuse every introduction).
    pub catalog: Rc<dyn CatalogLook>,
}

/// What management (consent and changes, B1) is made of: the way the vault is opened (it must prove knowledge: the passphrase way), the
/// service's own prompt, the words of the sentences, and the numbers of the consent.
///
/// Pattern: Parameter Object. Without it, or when any part is missing, management is ABSENT (every such verb refused), never open.
pub struct ManagementKit {
    /// The way the vault is opened (the same way the proof is checked against).
    pub unsealer: Arc<dyn Unsealer>,
    /// The service's own prompt.
    pub ask: Arc<dyn Ask>,
    /// What each sentence says.
    pub words: Arc<dyn ChallengeWords>,
    /// The numbers of the consent.
    pub limits: ConsentLimits,
}

impl ManagementKit {
    /// The password proof for the opened file (the stored sealed identity is read now; the store never leaves `Opened`), or the stable
    /// reason there is none.
    async fn prepare(self, opened: &Opened) -> Result<Prepared, &'static str> {
        // ONE prompt place for the whole of management: the new-password prompt and the consent prompt never stand open together (M1).
        let gate = Arc::new(OpenPrompt::default());
        let gated = Arc::new(GatedAsk::new(Arc::clone(&self.ask), Arc::clone(&gate)));
        let way = opened
            .password_change(
                Arc::clone(&self.unsealer),
                Arc::clone(&gated) as Arc<dyn Ask>,
                crate::new_password::standard_rule(),
                self.limits.wait().saturating_add(self.limits.grace()),
            )
            .map(|way| {
                Arc::new(GatedChange::new(Arc::new(way), Arc::clone(&gated))) as Arc<dyn WayChanger>
            })
            .map_err(ChangeRefusal::code)?;
        let proof = opened
            .password_proof(self.unsealer, self.ask, self.words)
            .await
            .map_err(NoPasswordProof::code)?;
        Ok(Prepared {
            proof,
            limits: self.limits,
            way,
            gate,
        })
    }
}

/// A password proof that is ready; it becomes the consent once the core exists.
struct Prepared {
    proof: PassphraseProof,
    limits: ConsentLimits,
    /// The act "change how the vault is opened": made from the opened file like the proof, handed to the core.
    way: Arc<dyn WayChanger>,
    /// The one prompt place the consent and the new-password prompt share.
    gate: Arc<OpenPrompt>,
}

impl Prepared {
    fn finish(self, core: &Rc<VaultCore>) -> Result<Rc<dyn Consent>, &'static str> {
        let consent = FreshProof::in_this_process(
            core.clone(),
            Arc::new(self.proof),
            self.limits,
            Rc::new(SystemClock),
        )
        .map_err(ManagementAbsent::code)?
        .with_gate(self.gate);
        Ok(Rc::new(consent))
    }
}

/// Open the vault file and make the factory of the connections of one running service.
///
/// `catalog` is the vault's own look into what the installed packages declare (`FactsLook` over the read form of the catalog module);
/// with no facts every introduction is refused.
///
/// # Errors
/// A chosen file that is missing (never a new vault there); the vault did not open. The message is the reason CODE only, never the
/// error's own text (the engine's text could quote a value).
pub async fn open_connections(
    file: &VaultFile,
    person: PersonRef,
    account: &KeyAccount,
    source: &dyn RootKeySource,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    composed: Composition,
) -> io::Result<Connections> {
    let Composition {
        management,
        catalog,
    } = composed;
    let create = if file.may_create() {
        Create::May
    } else {
        Create::Never
    };
    let now = Clock::system().now();
    let opened = open_within(
        file.path(),
        account,
        source,
        unsealer,
        ask,
        now,
        create,
        DEFAULT_WAIT,
    )
    .await
    .map_err(|e| match e {
        // A missing file at a chosen place: no vault is made there (decided inside the open, under the start lock).
        OpenError::Missing => io::Error::new(io::ErrorKind::NotFound, e.code()),
        other => io::Error::other(other.code()),
    })?;
    // The proof is made from the opened file BEFORE the core takes it over (the store never leaves `Opened`).
    let prepared = match management {
        None => Err("no-management-kit"),
        Some(kit) => kit.prepare(&opened).await,
    };
    let core = VaultCore::open(opened, person.clone(), Clock::system());
    let (core, prepared) = match prepared {
        Ok(p) => (core.with_way_changer(Arc::clone(&p.way)), Ok(p)),
        Err(reason) => (core, Err(reason)),
    };
    let core = Rc::new(core);
    let consent: Rc<dyn Consent> = match prepared.and_then(|p| p.finish(&core)) {
        Ok(consent) => consent,
        Err(reason) => {
            // A fixed word, never a value: why management is absent in this run.
            eprintln!("fs-vault-service: management absent: {reason}");
            Rc::new(NoManagement)
        }
    };
    Ok(Connections::new(Wiring {
        core,
        catalog,
        life: Rc::new(DataLife::standard()),
        clock: Rc::new(SystemClock),
        person,
        hygiene: Rc::new(SystemHygiene::standard()),
        flaws: Flaws::default(),
        consent,
    }))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver, channel};

    use fs_vault::testing::MemoryKeySource;
    use fs_vault::{KeyAccount, open_or_init};
    use fs_vault_envelope::{Passphrase, Purpose};
    use fs_vault_keyring::kit::ScriptedAsk;
    use fs_vault_keyring::{PassphraseUnsealer, WorkFactor};

    use super::*;

    /// A new-password prompt that stays open until the test lets it go.
    struct Waiting(Mutex<Receiver<()>>);

    impl Ask for Waiting {
        fn passphrase(&self, _: Purpose) -> Option<Passphrase> {
            let _ = self.0.lock().expect("lock").recv();
            Passphrase::new("a-brand-new-password".to_owned())
        }
    }

    /// Through the composed `Prepared`: the gate is free for the new-password prompt, a consent prompt cannot open while it is open,
    /// and the gate is free again afterwards (the proof half is covered by the consent tests over the same gate).
    #[tokio::test]
    async fn the_new_password_prompt_and_a_consent_prompt_never_stand_open_together() {
        let dir = tempfile::tempdir().unwrap();
        let account = KeyAccount::of("urn:uuid:0190aaaa-0000-7000-8000-000000000001");
        let keys = MemoryKeySource::new();
        let unsealer = || Arc::new(PassphraseUnsealer::new(WorkFactor::floor()));
        let opened = open_or_init(
            &dir.path().join("vault.db"),
            &account,
            &keys,
            &*unsealer(),
            &ScriptedAsk::new("old-password-1"),
            1,
        )
        .await
        .unwrap();
        let (release, wait) = channel();
        let kit = ManagementKit {
            unsealer: unsealer(),
            ask: Arc::new(Waiting(Mutex::new(wait))),
            words: Arc::new(
                crate::prompt_texts::parse_words(crate::prompt_texts::SHIPPED).unwrap(),
            ),
            limits: ConsentLimits::standard(),
        };
        let prepared = kit.prepare(&opened).await.unwrap_or_else(|e| panic!("{e}"));
        let gate = Arc::clone(&prepared.gate);
        let way = Arc::clone(&prepared.way);
        let change = way.change(&|| true);
        tokio::pin!(change);
        // The new-password prompt is open (the first poll started it on its own thread): a consent prompt cannot take the place.
        let first = tokio::time::timeout(std::time::Duration::from_millis(300), &mut change).await;
        assert!(
            first.is_err(),
            "the change ended before the prompt answered"
        );
        assert!(
            !gate.take(5),
            "a consent prompt opened during the new-password prompt"
        );
        release.send(()).unwrap();
        assert_eq!(change.await, Ok(()));
        // Afterwards the place is free again.
        assert!(gate.take(5));
        gate.release(5);
    }
}

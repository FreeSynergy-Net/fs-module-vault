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
use fs_kernel_types::PersonRef;
use fs_objects::v5::Clock;
use fs_vault::open_record::open_record;
use fs_vault::start_lock::DEFAULT_WAIT;
use fs_vault::{
    ChallengeWords, Create, NoPasswordProof, OpenError, Opened, PassphraseProof, VaultCore,
    WayChanger,
};
use fs_vault_envelope::{Ask, Unsealer};

use crate::catalog::CatalogLook;
use crate::consent::{Consent, ConsentLimits, ManagementAbsent, NoManagement};
use crate::flaw::Flaws;
use crate::fresh_proof::FreshProof;
use crate::hygiene::SystemHygiene;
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
    fn prepare(self, opened: &Opened, path: &Path) -> Result<Prepared, &'static str> {
        // ONE prompt place for the whole of management: the new-password prompt and the consent prompt never stand open together (M1).
        let gate = Arc::new(OpenPrompt::default());
        let gated = Arc::new(GatedAsk::new(Arc::clone(&self.ask), Arc::clone(&gate)));
        let limit = self.limits.wait().saturating_add(self.limits.grace());
        let rule = crate::new_password::standard_rule();
        let asked = Arc::clone(&gated) as Arc<dyn Ask>;
        // The password change of a record vault is the ROTATION: it locks the core out and the process ends after the answer.
        let inner: Arc<dyn WayChanger> = Arc::new(fs_vault::rotation_way::RotationWay::new(
            opened.rotation_source(),
            path.to_path_buf(),
            (Arc::clone(&self.unsealer), Arc::clone(&self.unsealer)),
            asked,
            rule,
            limit,
        ));
        // The core takes `Arc<dyn WayChanger>` (a local, non-`Send` trait object): the service runs on one thread.
        #[allow(clippy::arc_with_non_send_sync)]
        let way = Arc::new(GatedChange::new(inner, Arc::clone(&gated))) as Arc<dyn WayChanger>;
        let proof = opened
            .password_proof(self.unsealer, self.ask, self.words)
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
    let opened = open_record(file.path(), unsealer, ask, now, create, DEFAULT_WAIT)
        .await
        .map_err(|e| match e {
            // A missing file at a chosen place: no vault is made there (decided inside the open, under the start lock).
            OpenError::Missing => io::Error::new(io::ErrorKind::NotFound, e.code()),
            other => io::Error::other(other.code()),
        })?;
    if let Some(note) = truncation_note(opened.log_truncated()) {
        eprintln!("fs-vault-service: {note}");
    }
    // The proof is made from the opened file BEFORE the core takes it over (the store never leaves `Opened`).
    let prepared = match management {
        None => Err("no-management-kit"),
        Some(kit) => kit.prepare(&opened, file.path()),
    };
    // What a new entry of a kind is stamped with: the shipped data, held to the floors in code.
    let core = VaultCore::open(opened, person.clone(), Clock::system())
        .with_kinds(crate::entry_kinds::standard());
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
        life: Rc::new(crate::lease_rate::PacedLife::standard()),
        clock: Rc::new(SystemClock),
        person,
        hygiene: Rc::new(SystemHygiene::standard()),
        flaws: Flaws::default(),
        consent,
        peers: Rc::new(crate::peer_watch::ProcPeers),
    }))
}

#[cfg(test)]
mod tests;

/// The warn line of a start whose write-ahead log could not be truncated at the open (it stays busy and grows): `None` when it was.
/// A fixed word, never a value.
fn truncation_note(truncated: bool) -> Option<&'static str> {
    (!truncated).then_some("write-ahead log not truncated at the open (it stays busy)")
}

#[cfg(test)]
mod truncation_tests {
    use super::truncation_note;

    #[test]
    fn a_log_that_stays_busy_is_said_and_a_truncated_one_is_silent() {
        assert_eq!(truncation_note(true), None);
        assert!(truncation_note(false).is_some_and(|n| n.contains("not truncated")));
    }
}

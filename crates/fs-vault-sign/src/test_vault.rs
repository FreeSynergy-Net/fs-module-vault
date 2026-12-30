//! Pattern: Factory – [`TestVault`], a TEST vault in a folder for the tool `fs-vault-sign-files` (feature `testkeys`, never in a
//! program build): on the first use it makes the vault identity and ONE generated signing key and writes the PUBLIC key to
//! `public-key.asc`; later uses open the same key. Every signature gets one line in `audit.log`.
//!
//! # Guarantees
//! 1. A test vault only: its identity lies in the clear in `vault-identity.txt` of the folder (that is what makes it a test vault);
//!    the organization release key is never generated, imported or touched here.
//! 2. The key is sealed and opened through the same path as in the vault ([`crate::SealedKeySource`]), and signs through
//!    [`crate::VaultSigner`] with the shipped purposes and the system clock.
//! 3. Nothing is overwritten: the identity, the entry and the public key are created new or read.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use fs_vault_envelope::{Passphrase, Secret, SystemClock, VaultIdentity};

use crate::{
    AuditRefused, DirShelf, EntryRef, ImportRefused, KeyLabel, SealedKeySource, SignAudit,
    SignRecord, SigningPurposes, VaultSigner,
};

/// The file of the clear vault identity of a test vault.
pub const IDENTITY_FILE: &str = "vault-identity.txt";
/// The file of the public key of a test vault.
pub const PUBLIC_KEY_FILE: &str = "public-key.asc";
/// The file of the audit lines of a test vault.
pub const AUDIT_FILE: &str = "audit.log";

/// Why a test vault did not open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestVaultProblem {
    /// A file of the folder could not be read or written.
    Files,
    /// A file of the folder has another shape.
    Damaged,
    /// The new key was refused.
    Key(ImportRefused),
}

impl fmt::Display for TestVaultProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Files => f.write_str("test-vault-files"),
            Self::Damaged => f.write_str("test-vault-damaged"),
            Self::Key(refused) => write!(f, "test-vault-key {refused}"),
        }
    }
}

impl std::error::Error for TestVaultProblem {}

/// One line per signature in `audit.log` of the folder.
struct AuditLines(Mutex<PathBuf>);

impl SignAudit for AuditLines {
    fn record(&self, record: &SignRecord) -> Result<(), AuditRefused> {
        let path = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let line = format!(
            "signed entry {} version {} purpose {} fingerprint {} at {} bytes {} sha256 {}\n",
            record.entry,
            record.version.get(),
            record.purpose,
            record.fingerprint,
            record.at,
            record.data_len,
            record.data_sha256
        );
        OpenOptions::new()
            .append(true)
            .create(true)
            .open(&*path)
            .and_then(|mut file| file.write_all(line.as_bytes()))
            .map_err(|_| AuditRefused)
    }
}

/// An open test vault: its signer, the entry of its one key and the fingerprint.
pub struct TestVault {
    /// The signer over the folder.
    pub signer: VaultSigner<SealedKeySource<DirShelf>>,
    /// The entry of the key.
    pub entry: EntryRef,
    /// The fingerprint of the primary key.
    pub fingerprint: String,
}

fn create_new(path: &Path, text: &str) -> Result<(), TestVaultProblem> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .map_err(|_| TestVaultProblem::Files)
}

fn identity(dir: &Path) -> Result<VaultIdentity, TestVaultProblem> {
    let path = dir.join(IDENTITY_FILE);
    if path.exists() {
        let text = std::fs::read_to_string(&path).map_err(|_| TestVaultProblem::Files)?;
        return VaultIdentity::parse(&Secret::new(text.trim().to_owned()))
            .ok_or(TestVaultProblem::Damaged);
    }
    let made = VaultIdentity::generate();
    create_new(&path, made.to_secret_text().expose_secret())?;
    Ok(made)
}

impl TestVault {
    /// Opens the test vault in `dir`, or makes it there on the first use (the new key is locked with `passphrase` when one is
    /// given; the passphrase is sealed with the key, so later uses need none).
    ///
    /// # Errors
    /// [`TestVaultProblem`] for files that cannot be read or written, a damaged file, or a refused key.
    pub fn open_or_create(
        dir: &Path,
        passphrase: Option<Passphrase>,
    ) -> Result<Self, TestVaultProblem> {
        let purposes = SigningPurposes::shipped().map_err(|_| TestVaultProblem::Damaged)?;
        Self::open_with(dir, passphrase, purposes)
    }

    /// [`Self::open_or_create`] with the purposes data `purposes` instead of the shipped one (rows of a refusal).
    ///
    /// # Errors
    /// The same as [`Self::open_or_create`].
    pub fn open_with(
        dir: &Path,
        passphrase: Option<Passphrase>,
        purposes: SigningPurposes,
    ) -> Result<Self, TestVaultProblem> {
        std::fs::create_dir_all(dir).map_err(|_| TestVaultProblem::Files)?;
        let root = identity(dir)?;
        let shelf = DirShelf::new(dir);
        let stored = shelf.stored();
        if stored.is_none() && dir.join(crate::dir_shelf::ENTRY_FILE).exists() {
            return Err(TestVaultProblem::Damaged);
        }
        let audit = Arc::new(AuditLines(Mutex::new(dir.join(AUDIT_FILE))));
        let source = SealedKeySource::open(shelf, root);
        let signer = VaultSigner::new(source, Arc::new(SystemClock), audit, purposes);
        let (entry, fingerprint) = if let Some(found) = stored {
            found
        } else {
            let label = KeyLabel::new("test signing key").ok_or(TestVaultProblem::Damaged)?;
            let (made, public) = signer
                .generate_signing_key(
                    &label,
                    passphrase,
                    "FreeSynergy test vault <test-vault@freesynergy.invalid>",
                )
                .map_err(TestVaultProblem::Key)?;
            create_new(&dir.join(PUBLIC_KEY_FILE), &public)?;
            (made.entry, made.fingerprint)
        };
        Ok(Self {
            signer,
            entry,
            fingerprint,
        })
    }
}

impl fmt::Debug for TestVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestVault")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

//! Open the vault file, or make it: the one function and its table.
//!
//! Pattern: Template method – the fixed order take the start lock, fetch key, check the file, open encrypted, register
//! the tables; the variants (lock busy / no file / no key / wrong key / plaintext file / I/O or engine error) all end
//! in a refusal or a store, never in a silent new key. The start lock goes out with the store ([`Opened`]) and lives
//! as long as the [`crate::VaultCore`] that holds it: one core per file, in this process and in any other.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use fs_objects::v5::Store;
use fs_vault_envelope::{Ask, UnsealRefusal, Unsealer};

use crate::create::Create;
use crate::old_shapes::{refuse_plain_identity, refuse_plain_values};
use crate::resolve::resolve_key;
use crate::root_key::{KeyAccount, RootKeySource, SourceError, VaultFileKey};
use crate::seal::ValueSeal;
use crate::start_lock::{DEFAULT_WAIT, StartLock};
use crate::tables::DOMAIN;

/// Why the vault file did not open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The file exists but the key is not in the source: refused, never a new key over an existing file.
    KeyMissing,
    /// The engine reported a failed decryption: the key is wrong OR the encrypted pages are damaged (AES-GCM cannot
    /// tell them apart). Never offer a new key and never delete the file for this code either.
    KeyWrong,
    /// The file is a plain (unencrypted) database: refused, never worked on silently.
    Plaintext,
    /// The file still holds plain (hex) values from the first table shape: refused, never sealed on the way and never
    /// dropped. There are no such files in use; a person who has one exports the entries and starts a new file.
    PlainValues,
    /// The file still holds the vault's identity in the clear (the interim shape of V3): refused, never sealed on the
    /// way. V3 had no release, so there is no such file in use; a person who has one exports the entries and starts a
    /// new file.
    PlainIdentity,
    /// The identity in the file was sealed by another way than the one handed in (`way-differs`): switch with
    /// [`Opened::change_way`] after opening with the way that sealed it; never a silent new identity.
    WayDiffers,
    /// The way refused to seal or to open the identity: no person, wrong passphrase (one answer for both a wrong
    /// passphrase and damaged bytes), the key store not reachable.
    Unseal(UnsealRefusal),
    /// Another start or a running core holds the vault file's lock and did not let go within the wait.
    Busy,
    /// The key source failed.
    Source(SourceError),
    /// The file is not there and the caller did not allow a new vault ([`Create::Never`]): nothing is made, no key either.
    Missing,
    /// The file's existence could not be told (I/O error): never taken as "file missing", never a new key.
    Io(String),
    /// The engine or the file said no for another reason than the key (damaged, locked, short, schema).
    Store(String),
}

impl OpenError {
    /// Every stable code, in one place: whoever carries a code across a border (the service's exit reason) reads this list instead of
    /// copying it. A test makes every variant's code appear here.
    pub const CODES: [&'static str; 12] = [
        "key-missing",
        "vault-missing",
        "key-wrong",
        "busy",
        "values-not-sealed",
        "identity-not-sealed",
        "way-differs",
        "unseal",
        "file-not-encrypted",
        "key-source",
        "io",
        "store",
    ];

    /// The stable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::KeyMissing => "key-missing",
            Self::Missing => "vault-missing",
            Self::KeyWrong => "key-wrong",
            Self::Busy => "busy",
            Self::PlainValues => "values-not-sealed",
            Self::PlainIdentity => "identity-not-sealed",
            Self::WayDiffers => "way-differs",
            Self::Unseal(_) => "unseal",
            Self::Plaintext => "file-not-encrypted",
            Self::Source(_) => "key-source",
            Self::Io(_) => "io",
            Self::Store(_) => "store",
        }
    }
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Source(e) => write!(f, "{}: {e}", self.code()),
            Self::Unseal(r) => write!(f, "{}: {r}", self.code()),
            Self::Io(m) | Self::Store(m) => write!(f, "{}: {m}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for OpenError {}

/// The first 16 bytes of every plain `SQLite` file.
const PLAIN_HEADER: &[u8; 16] = b"SQLite format 3\0";

fn is_plaintext(path: &Path) -> bool {
    let mut head = [0_u8; 16];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && &head == PLAIN_HEADER
}

/// Only a failed decryption is the key's fault; every other engine message (damaged, short, locked) is `Store`, so
/// no screen may offer "new key" (= data loss) for a file that merely cannot be read now.
fn open_failed(e: &impl std::fmt::Display) -> OpenError {
    let msg = e.to_string();
    if msg.to_lowercase().contains("decryption failed") {
        OpenError::KeyWrong
    } else {
        OpenError::Store(msg)
    }
}

/// What `open_or_init` hands out: the store and the start lock that must live as long as the core built on it.
///
/// Pattern: Guard + Data holder – the lock rides along with the store; [`crate::VaultCore::open`] consumes it, so the
/// lock and every store clone fall together with the core. The fields are private: nobody can keep a store clone
/// that outlives the core (K1 of the review).
pub struct Opened {
    store: Arc<Store>,
    seal: Arc<ValueSeal>,
    lock: StartLock,
}

impl Opened {
    pub(crate) fn into_parts(self) -> (Arc<Store>, Arc<ValueSeal>, StartLock) {
        (self.store, self.seal, self.lock)
    }

    /// The proof of presence by the vault password for THIS file (the typed password must open the sealed identity stored in it). The
    /// store itself never leaves `Opened`.
    ///
    /// # Errors
    /// [`crate::NoPasswordProof`].
    pub async fn password_proof(
        &self,
        unsealer: Arc<dyn Unsealer>,
        ask: Arc<dyn Ask>,
        words: Arc<dyn crate::ChallengeWords>,
    ) -> Result<crate::PassphraseProof, crate::NoPasswordProof> {
        crate::PassphraseProof::of_store(&self.store, unsealer, ask, words).await
    }

    /// The password change for the opened file (the store never leaves `Opened`): it asks the NEW password through `ask`, held to
    /// `rule`, and replaces the sealed identity in one transaction. Made before the core takes the file over, like the proof.
    ///
    /// # Errors
    /// [`crate::ChangeRefusal::NotChangeable`] when the way proves nothing (no password to change).
    pub fn password_change(
        &self,
        unsealer: Arc<dyn Unsealer>,
        ask: Arc<dyn Ask>,
        rule: crate::NewPasswordRule,
    ) -> Result<crate::PasswordChange, crate::ChangeRefusal> {
        crate::PasswordChange::new(
            Arc::clone(&self.store),
            Arc::clone(&self.seal),
            unsealer,
            ask,
            rule,
        )
    }

    /// Seal the identity of the file again under another way (the values stay readable; only the way to open them
    /// changes). The file was opened with the way that sealed it, so the old way has proven itself already.
    ///
    /// # Errors
    /// `Unseal` when the new way refuses (no person, key store unreachable); `Store`.
    pub async fn change_way(
        &self,
        unsealer: &dyn Unsealer,
        ask: &dyn Ask,
    ) -> Result<(), OpenError> {
        self.seal.rewrap(&self.store, unsealer, ask).await
    }

    /// The seal of the file, for tests that build a repository of their own (feature `testing`).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn seal(&self) -> &Arc<ValueSeal> {
        &self.seal
    }

    /// The store, for tests that look into the file (feature `testing`, never in the service binary).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Give up the store and keep the lock (tests of the lock with own parts).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn into_lock(self) -> StartLock {
        self.lock
    }
}

/// | lock | file | key in the source | result |
/// |---|---|---|---|
/// | held by another | any | any | `Busy` after the wait (default 30 s) |
/// | free | missing | missing | `create`, new encrypted file |
/// | free | missing | there | use it, new file |
/// | free | there | missing | `KeyMissing` |
/// | free | there, plain | there | `Plaintext` |
/// | free | there | there, wrong | `KeyWrong` |
/// | free | there | there | open, then the identity is opened by the way handed in |
/// | free | existence or file creation fails (I/O) | any | `Io`, no key made |
/// | free | there, damaged or engine says no (not decryption) | there | `Store` |
///
/// The identity of the sealed values is stored ONLY sealed by `unsealer` (the active way of the unseal profile; the
/// caller finds it in its registry and hands in `ask`, the way to the person). Under the passphrase way `NoPerson`
/// is refused as `Unseal(NoPerson)`; a file sealed by another way is `WayDiffers`; a file with an identity in the
/// clear is `PlainIdentity` (refused, untouched).
///
/// The lock lives in the result: hold it as long as the vault is in use.
///
/// # Errors
/// [`OpenError`].
pub async fn open_or_init(
    path: &Path,
    account: &KeyAccount,
    source: &dyn RootKeySource,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
) -> Result<Opened, OpenError> {
    open_or_init_within(path, account, source, unsealer, ask, now, DEFAULT_WAIT).await
}

/// [`open_or_init`] with an own cap for the wait on the start lock.
///
/// # Errors
/// [`OpenError`]; `Busy` when the lock is not free within `wait`.
pub async fn open_or_init_within(
    path: &Path,
    account: &KeyAccount,
    source: &dyn RootKeySource,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
    wait: std::time::Duration,
) -> Result<Opened, OpenError> {
    open_within(path, account, source, unsealer, ask, now, Create::May, wait).await
}

/// [`open_or_init_within`] with the policy of making a new vault: [`Create::Never`] refuses a missing file as
/// [`OpenError::Missing`] under the start lock, before any key is fetched or made and before any file is created.
///
/// Honest limit: the file can still be removed by a program of the same OS user in the short time between this check and the
/// engine opening it; that is the same-user limit of the whole vault (D8), not closed here.
///
/// # Errors
/// [`OpenError`]; `Missing` for a missing file under [`Create::Never`].
#[allow(clippy::too_many_arguments)] // one open: the file, who, the key, the way, the person, the clock, the policy, the wait
pub async fn open_within(
    path: &Path,
    account: &KeyAccount,
    source: &dyn RootKeySource,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
    create: Create,
    wait: std::time::Duration,
) -> Result<Opened, OpenError> {
    // A first look, only so that a refusal makes not even a lock file; the one that counts is made again under the lock.
    if create == Create::Never
        && !path
            .try_exists()
            .map_err(|e| OpenError::Io(e.to_string()))?
    {
        return Err(OpenError::Missing);
    }
    let lock = StartLock::acquire(path, wait).await?;
    let (exists, key) = resolve_key(path, account, source, create)?;
    if exists && is_plaintext(path) {
        return Err(OpenError::Plaintext);
    }
    let name = path
        .to_str()
        .ok_or_else(|| OpenError::Store("path is not text".into()))?;
    let keys = VaultFileKey::new(key);
    let store = Store::open_encrypted(name, now, &keys, "vault")
        .await
        .map_err(|e| open_failed(&e))?;
    refuse_plain_values(&store).await?;
    refuse_plain_identity(&store).await?;
    store
        .register_domain(&DOMAIN, now)
        .await
        .map_err(|e| OpenError::Store(e.to_string()))?;
    let seal = ValueSeal::load_or_make(&store, unsealer, ask).await?;
    Ok(Opened {
        store: Arc::new(store),
        seal: Arc::new(seal),
        lock,
    })
}
